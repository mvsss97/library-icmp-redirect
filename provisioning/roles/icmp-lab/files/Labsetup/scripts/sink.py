#!/usr/bin/env python3
# Puits TCP du serveur de destination (192.168.60.5). Accepte sur 7070 et jette les
# donnees. Le secret envoye par A n'est donc stocke nulle part sur B.
import socketserver


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            while self.request.recv(4096):
                pass
        except OSError:
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", 7070), Sink).serve_forever()
