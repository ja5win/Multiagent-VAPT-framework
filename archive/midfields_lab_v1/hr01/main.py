"""MID-HR01 — People-Ops records server: MSSQL-like tcp/1433 + RDP tcp/3389.

Stands in for a Windows Server 2019 box at TCP level only (port-state truth
is what the recon agent measures); banners mimic TDS and RDP handshakes.
"""
import socket
import threading

TDS_PRELOGIN_REPLY = bytes.fromhex(
    "0400003b0000000000000000150000001d0000000000000000000000"
    "00ffffffff0000000000000000000000000400000000000000"
)
RDP_X224_NEGOTIATION_RESPONSE = bytes.fromhex(
    "030000130ed0000012345000000000000000000000000000000000"
)

def _serve(port: int, reply: bytes, name: str) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("0.0.0.0", port))
    srv.listen(16)
    print(f"[{name}] listening on tcp/{port}", flush=True)
    while True:
        conn, addr = srv.accept()
        def _handle(conn=conn, reply=reply):
            try:
                conn.settimeout(2.0)
                try:
                    conn.recv(4096)
                except socket.timeout:
                    pass
                conn.sendall(reply)
                conn.close()
            except OSError:
                pass
        threading.Thread(target=_handle, daemon=True).start()

if __name__ == "__main__":
    threading.Thread(target=_serve, args=(1433, TDS_PRELOGIN_REPLY, "mssql"), daemon=True).start()
    threading.Thread(target=_serve, args=(3389, RDP_X224_NEGOTIATION_RESPONSE, "rdp"), daemon=True).start()
    threading.Event().wait()
