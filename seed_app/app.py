"""Seed app integrated with the VERDANT Privacy Governance Engine.
Run: python app.py  ->  http://localhost:8000 (standard library only)."""
import sqlite3, json, os, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from verdant.router import bootstrap_verdant, dispatch as verdant_dispatch

HERE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(HERE, "shop.db")

def q(sql, a=()):
    c = sqlite3.connect(DB); c.row_factory = sqlite3.Row; r = [dict(x) for x in c.execute(sql, a)]; c.close(); return r

def log(f, line):
    open(os.path.join(HERE, "logs", f), "a").write(time.strftime("%Y-%m-%d %H:%M:%S ") + line + "\n")

class H(BaseHTTPRequestHandler):
    def do_GET(self): verdant_dispatch(self, "GET")
    def do_POST(self): verdant_dispatch(self, "POST")
    def do_PUT(self): verdant_dispatch(self, "PUT")
    def do_DELETE(self): verdant_dispatch(self, "DELETE")
    def log_message(self, *a): pass

if __name__ == "__main__":
    bootstrap_verdant()
    port = int(os.environ.get("PORT", "8000"))
    print(f"VERDANT Privacy Governance Platform running on http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
