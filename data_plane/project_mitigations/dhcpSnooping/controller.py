#!/usr/bin/env python3
# =============================================================================
# Controlador P4Runtime - DHCP snooping + DAI (plano de datos)
# =============================================================================
# Que hace:
#   Se ejecuta UNA sola vez, al inicio, y termina. Hace tres cosas:
#     1. Carga el programa P4 compilado en el switch BMv2.
#     2. Llena la tabla mac_forw: una regla por host, MAC destino -> puerto
#        (forwarding estatico, igual en todos los escenarios).
#     3. Crea el grupo multicast 1 con los 4 puertos, que el programa P4 usa
#        para inundar el broadcast.
#   Despues de esto, el controlador no interviene: toda la deteccion
#   (bindings, validacion de ARP y DHCP) ocurre dentro del switch.
#
# Este mismo controlador se usa, con otros archivos por defecto, para la
# tecnica por flujos y para el switch base sin mitigacion.
#
# Ejecucion (con el switch ya corriendo):
#   python3 controller.py
# =============================================================================
import argparse
import os
import sys

import grpc

# Para encontrar la librería p4runtime_lib que está en ../../utils/
sys.path.append(
    os.path.join(os.path.dirname(os.path.abspath(__file__)), '../../utils/'))
import p4runtime_lib.bmv2
import p4runtime_lib.helper
from p4runtime_lib.error_utils import printGrpcError
from p4runtime_lib.switch import ShutdownAllSwitchConnections


# Instala el forwarding estatico y el grupo multicast del broadcast.
def writeRules(p4info_helper, sw):
    # Lista de puertos del grupo multicast (se llena dentro del for)
    replicas=[]
    # Los 4 hosts de la topologia. La IP solo se usa para el mensaje en pantalla:
    # en esta tecnica las IPs las asigna el servidor DHCP.
    hosts=[
        {"ip" : "10.0.0.1", "mac" : "00:00:00:00:00:01", "port":1},
        {"ip" : "10.0.0.2", "mac" : "00:00:00:00:00:02", "port":2},
        {"ip" : "10.0.0.3", "mac" : "00:00:00:00:00:03", "port":3},
        {"ip" : "10.0.0.4", "mac" : "00:00:00:00:00:04", "port":4},
    ]
    for host in hosts:

        # Regla de la tabla mac_forw: si la MAC destino es la del host,
        # ejecutar la accion forward con su puerto
        table_entry_fw = p4info_helper.buildTableEntry(
            table_name="MyIngress.mac_forw",
            match_fields={
                "hdr.eth.dstAddr": host["mac"]
                },
            action_name="MyIngress.forward",
            action_params={
                "port": host["port"]
                }
        )
        sw.WriteTableEntry(table_entry_fw)
        # El puerto del host se agrega al grupo multicast
        replicas.append({"egress_port": host["port"], "instance": 1})
        print("Reglas instaladas para:", host["ip"])
    # Grupo multicast 1 con los 4 puertos. Cuando el programa P4 pone
    # mcast_grp = 1, el switch saca una copia del paquete por cada puerto del
    # grupo (la copia al puerto de entrada se descarta en el egress del P4).
    # Se crea fuera del for, una sola vez: crearlo dos veces da ALREADY_EXISTS.
    mc_entry = p4info_helper.buildMulticastGroupEntry(1, replicas)
    sw.WritePREEntry(mc_entry)

def main(p4info_file_path, bmv2_file_path):
    # Traduce nombres (tablas, acciones) a los IDs que usa P4Runtime
    p4info_helper = p4runtime_lib.helper.P4InfoHelper(p4info_file_path)

    try:
        # 1. Conectarse al switch
        s1 = p4runtime_lib.bmv2.Bmv2SwitchConnection(
            name='s1',
            address='127.0.0.1:50051',
            device_id=0,
            proto_dump_file='logs/s1-p4runtime-requests.txt')

        # 2. Declararse controlador principal (obligatorio antes de escribir)
        s1.MasterArbitrationUpdate()

        # 3. Cargar el programa P4 (ojo: esto borra las tablas)
        s1.SetForwardingPipelineConfig(p4info=p4info_helper.p4info,
                                       bmv2_json_file_path=bmv2_file_path)
        print("Programa P4 instalado en s1")

        # 4. Escribir las reglas
        writeRules(p4info_helper, s1)
        print("Reglas instaladas. El switch ya trabaja solo.")

    except grpc.RpcError as e:
        printGrpcError(e)

    ShutdownAllSwitchConnections()


if __name__ == '__main__':
    # Archivos del programa compilado (los genera p4c-bm2-ss en la carpeta build).
    # Se pueden cambiar con --p4info y --bmv2-json.
    parser = argparse.ArgumentParser(description='CONTROLADOR dhcpsnooping')
    parser.add_argument('--p4info', type=str,
                        default='./build/dhcpsnooping.p4.p4info.txtpb')
    parser.add_argument('--bmv2-json', type=str,
                        default='./build/dhcpsnooping.json')
    args = parser.parse_args()
    main(args.p4info, args.bmv2_json)
