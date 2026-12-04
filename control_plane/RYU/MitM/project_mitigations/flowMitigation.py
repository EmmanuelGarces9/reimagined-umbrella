# =============================================================================
# Deteccion por flujos en Ryu - plano de control
# =============================================================================
# Que hace:
#   Cuenta los ARP que envia cada puerto y bloquea el puerto que supere un umbral.
#   Requests y Replies se cuentan por separado, con ventanas distintas:
#     - Requests (arp_op = 1): mas de 10 en 1 s  -> escaneo de red (p. ej. nmap)
#     - Replies  (arp_op = 2): mas de 6 en 15 s  -> spoofing (p. ej. arpspoof)
#   El puerto 1 (servidor DHCP) no se revisa.
#   Los umbrales salen de medir el trafico ARP sano de la red.
#
# Como cuenta:
#   - El SWITCH cuenta: en la tabla 0 hay dos reglas por puerto (una para
#     Requests y otra para Replies). Cada regla de OpenFlow tiene un contador
#     de paquetes. Los ARP NO suben al controlador.
#   - El CONTROLADOR consulta esos contadores cada 1 s (FlowStatsRequest),
#     compara con la consulta anterior y decide si bloquea.
#
# Pipeline de OpenFlow (dos tablas):
#   - Tabla 0 (este archivo): reglas de conteo y reglas de bloqueo.
#   - Tabla 1 (switch_flowmods.py): forwarding estatico y broadcast inundado.
#
# Ejecucion (junto con la base de forwarding):
#   ryu-manager switch_flowmods.py flowMitigation.py
# =============================================================================

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ether_types, ethernet, arp, dhcp, udp
from ryu.lib import hub
import time
from collections import deque

# Tiempo (en segundos) que dura el bloqueo de un puerto (hard_timeout de la regla)
bloq_time=300
# True: muestra en pantalla las tasas de cada puerto en cada consulta (modo info).
# False: esos mensajes solo salen en modo debug.
info=False

class flowMitigation(app_manager.RyuApp):

    OFP_VERSIONS=[ofproto_v1_3.OFP_VERSION]

    def __init__(self, *_args, **_kwargs):
        super(flowMitigation,self).__init__(*_args, **_kwargs)
        # Switches conectados (id -> datapath), para consultarles las estadisticas
        self.datapaths={}
        # Ultima lectura de cada contador: (switch, puerto, arp_op) -> (hora, paquetes)
        # Sirve para calcular cuantos ARP llegaron desde la consulta anterior.
        self.prev_stats={}
        # Hilo en segundo plano que consulta las estadisticas cada 1 s
        hub.spawn(self.monitoreo)
        # Puertos que no se revisan: el 1 es el del servidor DHCP (puerto confiable)
        self.aut_ports=[1]
        # Historial de lecturas del contador de Replies, para la ventana de 15 s:
        # (switch, puerto, 2) -> ultimas 16 lecturas acumuladas
        self.historial={}

    # Se ejecuta una sola vez, cuando el switch se conecta.
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser


        self.datapaths[dp.id]=dp

        # Regla de paso (prioridad 0, match vacio): todo lo que no coincide con otra
        # regla de la tabla 0 sigue a la tabla 1 (forwarding).
        gototable1=parser.OFPInstructionGotoTable(1)
        match1=parser.OFPMatch()
        mod1=parser.OFPFlowMod(datapath=dp, table_id=0, priority=0, match=match1, instructions=[gototable1])
        dp.send_msg(mod1)

        # Se le pide al switch la lista de sus puertos, para instalar los
        # contadores de cada uno (la respuesta llega a switch_ports)
        port_request=parser.OFPPortDescStatsRequest(dp)
        dp.send_msg(port_request)

    # Recibe la lista de puertos e instala dos reglas de conteo por puerto.
    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def switch_ports(self, ev):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser



        for port in msg.body:
            # Se ignoran los puertos internos del switch (por ejemplo, el LOCAL)
            if port.port_no >= ofp.OFPP_MAX:
                continue
            # Para usar arp_op en el match, OpenFlow exige tambien eth_type=0x0806 (ARP).
            # Cada ARP coincide solo con la regla de su tipo, asi que cada regla lleva
            # su propio contador. Las dos reglas no bloquean nada: solo cuentan y mandan
            # el paquete a la tabla 1.
            match=parser.OFPMatch(in_port=port.port_no, eth_type=0x0806, arp_op=1) #contador de Request

            gototable1=parser.OFPInstructionGotoTable(1)
            mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=150, match=match, instructions=[gototable1])
            dp.send_msg(mod)

            match=parser.OFPMatch(in_port=port.port_no, eth_type=0x0806, arp_op=2) #contador de replies

            gototable1=parser.OFPInstructionGotoTable(1)
            mod=parser.OFPFlowMod(datapath=dp, table_id=0, priority=150, match=match, instructions=[gototable1])
            dp.send_msg(mod)



            self.logger.info("Contador instalado en el puerto %s", port.port_no)


    # Se ejecuta cada vez que llega la respuesta a una consulta de estadisticas (cada 1 s).
    # Aqui se toman las decisiones de bloqueo.
    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def flow_stats(self, ev):
        msg=ev.msg
        dp=msg.datapath
        actual_time=time.time()
        dp_id=dp.id
        ofp=dp.ofproto
        parser=dp.ofproto_parser



        for stats in msg.body:
            # Solo interesan las reglas de conteo (prioridad 150); se ignoran
            # la regla de paso (0) y las de bloqueo (200)
            if stats.priority != 150:
                continue
            op=stats.match["arp_op"]                # 1 = Request, 2 = Reply
            port=stats.match['in_port']
            actual_pkt_count=stats.packet_count     # paquetes acumulados desde que se instalo la regla
            key=(dp_id, port, op)

            # --- Escaneo (Requests): ventana de 1 s ---
            # Se compara con la consulta anterior: dpkts = Requests que llegaron en el ultimo segundo
            if key in self.prev_stats:
                before_time, before_pkt_count = self.prev_stats[key]
                dt=actual_time - before_time
                dpkts=actual_pkt_count - before_pkt_count
                rate=dpkts / dt


                if info==False: self.logger.debug("puerto: %s ---> %.2f ARP/s de tasa \n ", port, rate)
                else: self.logger.info("puerto: %s ---> %.2f ARP/s de tasa \n ", port, rate)

                # Umbral del escaneo: mas de 10 Requests desde la consulta anterior.
                # Se compara la cantidad (dpkts) y no la tasa, para contar igual que P4
                # aunque la consulta no llegue exactamente cada 1 s.
                if op==1:
                    if dpkts>10:
                        if port in self.aut_ports:
                            if info==False: self.logger.debug("Puerto %s, (autorizado), con %.2f ARP-REQUEST/s, no se bloquea", port, rate)
                            else: self.logger.info("Puerto %s, (autorizado), con %.2f ARP/s, no se bloquea", port, rate)

                        else:
                            # Bloqueo: regla de prioridad 200 sin acciones (descarta todo lo
                            # que entre por el puerto). Gana sobre las reglas de conteo (150),
                            # asi que el contador de ese puerto deja de subir.
                            self.logger.warning("El puerto %s, no autorizado esta mandando %.2f ARP-REQUEST/s, bloqueando por %s segundos", port, rate, bloq_time)
                            match=parser.OFPMatch(in_port=port)
                            inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
                            bloq=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst, hard_timeout=bloq_time)
                            dp.send_msg(bloq)

            # Se guarda la lectura actual para compararla en la siguiente consulta
            self.prev_stats[key]=(actual_time, actual_pkt_count)

            # --- Spoofing (Replies): ventana deslizante de 15 s ---
            # Se guardan las ultimas 16 lecturas acumuladas (una por segundo = 15 s
            # entre la primera y la ultima). La diferencia entre la ultima y la primera
            # es la cantidad de Replies de los ultimos 15 s.
            # Se evalua desde la segunda lectura, para no dejar un punto ciego al inicio.
            if op==2:
                if key not in self.historial:
                    self.historial[key]=deque(maxlen=16)
                self.historial[key].append(actual_pkt_count)

                if len(self.historial[key])>=2:
                    accumulated_num=self.historial[key][-1]-self.historial[key][0]
                    # Umbral del spoofing: mas de 6 Replies en la ventana
                    if accumulated_num>6 and port not in self.aut_ports:
                        self.logger.warning("El puerto %s mando %s ARP-REPLY en 15 s o menos, bloqueando por %s segundos", port, accumulated_num, bloq_time)
                        match=parser.OFPMatch(in_port=port)
                        inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, [])]
                        bloq=parser.OFPFlowMod(datapath=dp, table_id=0, priority=200, match=match, instructions=inst, hard_timeout=bloq_time)
                        dp.send_msg(bloq)
                        # Se vacia el historial: si no, durante los siguientes 15 s la
                        # diferencia seguiria superando el umbral y se reenviaria el
                        # bloqueo cada segundo (reiniciando el hard_timeout).
                        self.historial[key].clear()


    # Hilo en segundo plano: cada 1 s pide las estadisticas de todas las reglas
    # a cada switch conectado. Las respuestas llegan a flow_stats.
    def monitoreo(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser=dp.ofproto_parser
                stats_request=parser.OFPFlowStatsRequest(dp)
                dp.send_msg(stats_request)
            hub.sleep(1)
