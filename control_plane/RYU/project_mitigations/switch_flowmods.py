# =============================================================================
# Base de forwarding en Ryu - comun a todas las tecnicas del plano de control
# =============================================================================
# Que hace:
#   Instala en la tabla 1 un forwarding ESTATICO, igual al del switch base de P4:
#     - Una regla por host: MAC destino -> puerto (equivale a la tabla mac_forw de P4).
#     - Una regla de broadcast: MAC destino ff:ff:ff:ff:ff:ff -> FLOOD
#       (equivale al grupo multicast de P4). FLOOD nunca devuelve el paquete
#       por el puerto de entrada, asi que no hace falta un filtro aparte.
#   No hay aprendizaje de MACs ni ARP responder, para que el forwarding no
#   influya en la comparacion entre escenarios.
#   Tampoco hay regla table-miss: lo que no coincide con ninguna regla se
#   descarta, igual que el default_action = drop() de P4.
#
# Uso: se ejecuta junto con una tecnica de mitigacion, que pone sus reglas en la
# tabla 0 y manda a la tabla 1 lo que pasa la revision:
#   ryu-manager switch_flowmods.py dhcpsnooping.py
#   ryu-manager switch_flowmods.py flowMitigation.py
# =============================================================================

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, set_ev_cls, CONFIG_DISPATCHER
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet

class switch_flowmod(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(switch_flowmod, self).__init__(*args, **kwargs)

    # Se ejecuta una sola vez, cuando el switch se conecta al controlador.
    # Instala todas las reglas de forwarding; despues el controlador no interviene.
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        msg=ev.msg
        dp=msg.datapath
        ofp=dp.ofproto
        parser=dp.ofproto_parser


        # Los 4 hosts de la topologia, con su MAC y el puerto del switch donde estan.
        # Es la misma lista que usa el controlador de P4 para la tabla mac_forw.
        hosts=[
            {"ip" : "10.0.0.1", "mac" : "00:00:00:00:00:01", "port":1},
            {"ip" : "10.0.0.2", "mac" : "00:00:00:00:00:02", "port":2},
            {"ip" : "10.0.0.3", "mac" : "00:00:00:00:00:03", "port":3},
            {"ip" : "10.0.0.4", "mac" : "00:00:00:00:00:04", "port":4},
        ]
        # Unicast: una regla por host. El match es solo por MAC destino (como mac_forw)
        # y las reglas no tienen timeout: son permanentes.
        for host in hosts:

            match=parser.OFPMatch(eth_dst=host["mac"])
            actions=[parser.OFPActionOutput(host["port"])]
            inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
            mod=parser.OFPFlowMod(datapath=dp, table_id=1, priority=1, match=match, instructions=inst)
            dp.send_msg(mod)


        # Broadcast (ARP Requests, DHCP Discover, etc.): se inunda por todos los
        # puertos menos el de entrada.
        match=parser.OFPMatch(eth_dst="ff:ff:ff:ff:ff:ff")
        actions=[parser.OFPActionOutput(ofp.OFPP_FLOOD)]
        inst=[parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        mod=parser.OFPFlowMod(datapath=dp, table_id=1, priority=1, match=match, instructions=inst)
        dp.send_msg(mod)


        self.logger.info("Switch %s conectado, instalando reglas", dp.id)

