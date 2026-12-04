# =============================================================================
# DHCP snooping + DAI (Dynamic ARP Inspection) en Ryu - plano de control
# =============================================================================
# Que hace:
#   1. DHCP snooping: aprende de las respuestas del servidor DHCP legitimo que
#      IP se le asigno a cada cliente, con que MAC y en que puerto esta.
#      Con eso arma la "tabla de verdad": IP -> (MAC, puerto).
#   2. DAI: cada ARP que llega por un puerto no confiable se manda al
#      controlador y se valida contra la tabla de verdad. Si no coincide,
#      se bloquea el puerto que lo envio.
#   3. Si un puerto distinto al del servidor envia una respuesta DHCP
#      (servidor DHCP falso), tambien se bloquea.
#
# Pipeline de OpenFlow (dos tablas):
#   - Tabla 0 (este archivo): revision. ARP y DHCP van al controlador;
#     el resto pasa directo a la tabla 1.
#   - Tabla 1 (switch_flowmods.py): forwarding estatico (MAC destino -> puerto)
#     y broadcast inundado. Es la misma base que el switch P4.
#
# Topologia: h1 (puerto 1) es el servidor DHCP y el unico puerto confiable.
#
# Ejecucion (junto con la base de forwarding):
#   ryu-manager switch_flowmods.py dhcpsnooping.py
# =============================================================================

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ether_types, ethernet, arp, dhcp, udp

# Puerto donde esta el servidor DHCP legitimo (h1). Es el unico puerto confiable:
# sus ARP no se revisan y es el unico que puede enviar respuestas DHCP.
puerto_confiable=1

class mitigacionDhcp(app_manager.RyuApp):
    OFP_VERSIONS=[ofproto_v1_3.OFP_VERSION]

    def __init__(self, *_args, **_kwargs):
        super(mitigacionDhcp,self).__init__(*_args, **_kwargs)
        # Tabla de verdad (bindings): IP -> (MAC, puerto).
        # Se llena unicamente con los DHCP ACK del servidor legitimo.
        self.tabla_verdad={}
        # "Libreta A": MAC del cliente -> puerto por donde envio su Discover/Request.
        # Hace falta porque el ACK llega por el puerto del servidor y no dice
        # en que puerto esta el cliente.
        self.mac_puerto={}
        # Puertos fijos de los 4 hosts: son las mismas reglas estaticas de la base
        # (switch_flowmods.py). Se usan para reenviar los ARP validos desde el
        # controlador, porque un PacketOut no puede retomar el pipeline en la tabla 1.
        self.puerto_fijo={"00:00:00:00:00:01":1, "00:00:00:00:00:02":2,
                  "00:00:00:00:00:03":3, "00:00:00:00:00:04":4}



    # Se ejecuta una sola vez, cuando el switch se conecta al controlador.
    # Instala las reglas de la tabla 0, que deciden que se revisa y que no.
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser

        # Regla 1: todo ARP (ethertype 0x0806)
        match1=parser.OFPMatch(eth_type=0x0806)

        # Regla 2: mensajes del servidor DHCP (Offer, ACK, NAK): UDP con puerto destino 68
        match2=parser.OFPMatch(eth_type=0x800, ip_proto=17, udp_dst=68)

        # Regla 3: mensajes del cliente DHCP (Discover, Request): UDP con puerto destino 67
        match3=parser.OFPMatch(eth_type=0x800, ip_proto=17, udp_dst=67)

        # Reglas 1 y 2: el paquete se manda COMPLETO al controlador y espera su decision
        # (el controlador lo reenvia con un PacketOut o lo descarta).
        actions=[parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod1=parser.OFPFlowMod(datapath=dp, table_id=0, priority=100, match=match1, instructions=inst)
        mod2=parser.OFPFlowMod(datapath=dp, table_id=0, priority=100, match=match2, instructions=inst)

        # Regla 3: hace dos cosas a la vez. Manda una COPIA al controlador (solo para
        # anotar el puerto del cliente) y el original sigue a la tabla 1, donde se
        # inunda como cualquier broadcast. Asi el Discover no espera al controlador.
        gototable1=parser.OFPInstructionGotoTable(1)
        inst3=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions), gototable1]
        mod3=parser.OFPFlowMod(datapath=dp, table_id=0, priority=100, match=match3, instructions=inst3)

        dp.send_msg(mod1)
        dp.send_msg(mod2)
        dp.send_msg(mod3)

        # Regla de paso (prioridad 0, match vacio): todo lo que no es ARP ni DHCP
        # pasa directo a la tabla 1 (forwarding), sin revision.
        match4=parser.OFPMatch()
        mod4=parser.OFPFlowMod(datapath=dp, table_id=0, priority=0, match=match4, instructions=[gototable1])
        dp.send_msg(mod4)

        self.logger.info("Switch conectado, instalando reglas ARP")

    # Se ejecuta cada vez que el switch le manda un paquete al controlador (packet-in).
    # Separa los ARP de los DHCP y llama a la funcion que corresponde.
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self,ev):
        msg=ev.msg
        # Solo nos interesan los paquetes que vienen de la tabla 0 (la de revision)
        if msg.table_id != 0:
            return
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser

        # Se decodifica el paquete para leer sus cabeceras
        pkt = packet.Packet(msg.data)
        ethO = pkt.get_protocol(ethernet.ethernet)
        arpO = pkt.get_protocol(arp.arp)
        dhcpO = pkt.get_protocol(dhcp.dhcp)
        puerto_entrada=msg.match['in_port']

        if arpO:
            self.comprobarArp(ev, arpO, ethO)
        elif dhcpO:
            self.dhcpsnoop(ev, dhcpO, puerto_entrada)
        else:
            return

    # DHCP snooping: procesa los mensajes DHCP y arma la tabla de verdad.
    def dhcpsnoop(self, ev, dhcpO, in_port):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser

        # 1. mensaje del cliente (Discover, Request): solo anotar su puerto
        #    (op = 1 en la cabecera DHCP significa mensaje del cliente)
        if dhcpO.op==1:
            self.mac_puerto[dhcpO.chaddr]=in_port         # libreta A
            self.logger.info("Cliente %s en el puerto %s", dhcpO.chaddr, in_port)
            return                                        # el original ya siguio a la tabla 1

        # 2. mensaje de servidor por un puerto no confiable: bloquear
        #    Se instala una regla de prioridad 200 sin acciones: todo lo que entre
        #    por ese puerto se descarta en el switch.
        if in_port!=puerto_confiable:
            self.logger.warning("Llego un dhcp del puerto %s que no corresponde al servidor, bloqueandolo...", in_port)
            match=parser.OFPMatch(in_port=in_port)
            inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
            mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst)
            dp.send_msg(mod)
            return

        # 3. viene del servidor (Offer, ACK o NAK): buscar el puerto del cliente
        #    en la libreta A, usando su MAC (chaddr)
        mac_cliente=dhcpO.chaddr
        if mac_cliente in self.mac_puerto:
            puerto_salida=self.mac_puerto[mac_cliente]
        else:
            puerto_salida=ofp.OFPP_FLOOD

        # 4. solo el ACK crea el binding: IP -> (MAC, puerto)
        #    yiaddr es la IP que el servidor le asigna al cliente.
        #    El binding se guarda ANTES de reenviar el ACK, para que ya exista
        #    cuando el cliente mande su primer ARP con la IP nueva.
        if self.tipo_dhcp(dhcpO)==5 and mac_cliente in self.mac_puerto:
            ip_asignada=dhcpO.yiaddr
            self.tabla_verdad[ip_asignada]=(mac_cliente, puerto_salida)
            self.logger.info("Aprendiendo que la mac %s en el puerto %s va a tener la ip %s", mac_cliente, puerto_salida, ip_asignada)

        # 5. reenviar directo al cliente (Offer, ACK y NAK), sin inundar
        actions=[parser.OFPActionOutput(puerto_salida)]
        out=parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER, in_port=in_port, actions=actions, data=msg.data)
        dp.send_msg(out)

    # Devuelve el tipo de mensaje DHCP leyendo la opcion 53:
    # 1 Discover, 2 Offer, 3 Request, 5 ACK, 6 NAK.
    def tipo_dhcp(self, dhcpObj):
        for opcion in dhcpObj.options.option_list:
            if opcion.tag == 53:
                return opcion.value[0]
        return None

    # DAI: valida un ARP contra la tabla de verdad.
    # Si es valido lo reenvia; si no, bloquea el puerto que lo envio.
    def comprobarArp(self, ev, arpO, ethO):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser
        eth_mac=ethO.src            # MAC origen en la cabecera Ethernet
        mac_origen=arpO.src_mac     # MAC que el ARP dice tener (sender MAC)
        mac_destino=ethO.dst        # MAC destino en Ethernet (para reenviarlo)
        ip_envia=arpO.src_ip        # IP que el ARP dice tener (sender IP)
        puerto_entrada=msg.match['in_port']
        ip_destino=arpO.dst_ip

        # 0. puerto confiable (servidor DHCP): no se revisa, igual que P4 y Cisco
        if puerto_entrada==puerto_confiable:
            self.logger.info("ARP del puerto confiable, no se revisa")
            self.reenviar(dp, msg, puerto_entrada, mac_destino)
            return

        # 1. MAC de Ethernet distinta de la del ARP
        #    Un host legitimo usa la misma MAC en las dos cabeceras.
        if eth_mac!=mac_origen:
            self.logger.warning("Paquete sospechoso, bloqueando puerto %s", puerto_entrada)
            match=parser.OFPMatch(in_port=puerto_entrada)
            inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
            mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst)
            dp.send_msg(mod)
            return

        # 2. IP con binding: comparar MAC y puerto
        #    Esta es la revision que detecta el ARP spoofing: el atacante dice tener
        #    la IP de otro host, pero su MAC o su puerto no coinciden con el binding.
        if ip_envia in self.tabla_verdad:
            mac_real, puerto_real=self.tabla_verdad[ip_envia]

            if mac_real!=mac_origen or puerto_entrada!=puerto_real:
                self.logger.warning("ataque ARP detectado, bloqueando el puerto %s", puerto_entrada)
                match=parser.OFPMatch(in_port=puerto_entrada)
                inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
                mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst)
                dp.send_msg(mod)
                return

            self.logger.info("Es un arp sano, la mac %s corresponde con la mac registrada de la tabla dhcp.....", mac_origen)
            self.reenviar(dp, msg, puerto_entrada, mac_destino)
            return

        # 3. IP sin binding: ningun ACK asigno esa IP, asi que el host se la puso a
        #    mano (IP estatica) o se la invento. Se bloquea.
        #    Excepcion: los ARP probe (IP origen 0.0.0.0), que un host envia para
        #    comprobar si una IP esta libre antes de usarla.
        if ip_envia not in ["0.0.0.0", "255.255.255.255"]:
            self.logger.warning("Es un ataque, el atacante esta usando ip estatica")
            match=parser.OFPMatch(in_port=puerto_entrada)
            inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
            mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst)
            dp.send_msg(mod)
        else:
            self.logger.info("Es un arp probe, dejemoslo pasar")
            self.reenviar(dp, msg, puerto_entrada, mac_destino)


    # Reenvia un ARP valido con las mismas reglas de la base (tabla 1):
    # unicast al puerto fijo del host, broadcast inundado.
    # Hace falta repetir esas reglas aqui porque el controlador no puede devolver
    # el paquete a la tabla 1: un PacketOut a OFPP_TABLE lo meteria otra vez en la
    # tabla 0, que lo volveria a mandar al controlador (ciclo infinito).
    def reenviar(self, dp, msg, puerto_entrada, mac_destino):
        ofp=dp.ofproto
        parser=dp.ofproto_parser

        if mac_destino in self.puerto_fijo:
            puerto_salida=self.puerto_fijo[mac_destino]      # unicast a un host conocido
        else:
            puerto_salida=ofp.OFPP_FLOOD                      # broadcast (o MAC desconocida)

        actions=[parser.OFPActionOutput(puerto_salida)]
        out=parser.OFPPacketOut(datapath=dp, buffer_id=ofp.OFP_NO_BUFFER,
                                in_port=puerto_entrada, actions=actions, data=msg.data)
        dp.send_msg(out)




