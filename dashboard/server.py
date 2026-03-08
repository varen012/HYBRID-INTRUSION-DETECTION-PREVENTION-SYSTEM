import asyncio
import json
import os
import http.server
import socketserver
import threading
import websockets
from typing import Set

class DashboardServer:
    """
    HTTP and WebSocket server for the NetShield IDS Dashboard.
    Serves static files via HTTP and pushes real-time alerts via WebSockets.
    """
    def __init__(self, alert_manager, port=8080):
        self.alert_manager = alert_manager
        self.port = port
        self.ws_port = port + 1 # WebSockets run on a separate port for simplicity in this setup
        self.connected_clients: Set[websockets.WebSocketServerProtocol] = set()
        
        # Register the callback to push new alerts to connected clients
        self.alert_manager.register_callback(self.broadcast_alert)

    def broadcast_alert(self, alert_dict):
        """
        Callback fired by AlertManager. Pushes the alert to all connected WebSocket clients.
        Since this is called from the main thread/detection thread, we need to schedule
        it safely on the asyncio event loop.
        """
        if self.connected_clients:
            message = json.dumps(alert_dict)
            
            # Since the asyncio loop runs in a separate thread, we use run_coroutine_threadsafe
            if hasattr(self, 'loop') and self.loop:
                asyncio.run_coroutine_threadsafe(self._broadcast(message), self.loop)

    async def _broadcast(self, message):
        """Internal awaitable for broadcasting."""
        if self.connected_clients:
            await asyncio.gather(
                *[client.send(message) for client in self.connected_clients],
                return_exceptions=True
            )

    async def ws_handler(self, websocket, path):
        """
        Handles incoming WebSocket connections.
        Expected path: ws://localhost:8081/ws
        """
        if path == "/ws":
            self.connected_clients.add(websocket)
            try:
                # Keep connection alive and listen for (mostly ignored) client messages
                async for message in websocket:
                    pass
            except websockets.exceptions.ConnectionClosed:
                pass
            finally:
                self.connected_clients.remove(websocket)

    def start_http_server(self):
        """Starts the standard HTTP server for static files and API endpoints."""
        manager = self.alert_manager # Capture for the handler
        
        class APIRequestHandler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                # Serve files from the 'static' directory
                static_dir = os.path.join(os.path.dirname(__file__), 'static')
                super().__init__(*args, directory=static_dir, **kwargs)

            def do_GET(self):
                # Custom API endpoints
                if self.path == '/api/stats':
                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    stats = manager.storage.get_stats() if manager.storage else {}
                    self.wfile.write(json.dumps(stats).encode('utf-8'))
                    return
                    
                if self.path == '/api/recent':
                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    recent = manager.get_recent(50)
                    self.wfile.write(json.dumps(recent).encode('utf-8'))
                    return
                    
                if self.path == '/api/export':
                    self.send_response(200)
                    self.send_header('Content-type', 'application/json')
                    self.end_headers()
                    if manager.storage:
                        export_path = os.path.abspath("alerts_export.csv")
                        manager.storage.export_csv(export_path)
                        self.wfile.write(json.dumps({"status": "success", "file": export_path}).encode('utf-8'))
                    else:
                        self.wfile.write(json.dumps({"status": "error", "message": "No storage configured"}).encode('utf-8'))
                    return

                # Fallback to standard static file serving
                return super().do_GET()

        # Suppress standard logging to keep the console clean for IDS alerts
        class QuietServer(socketserver.TCPServer):
            allow_reuse_address = True
        
        APIRequestHandler.log_message = lambda *args: None

        with QuietServer(("", self.port), APIRequestHandler) as httpd:
            print(f"[*] Dashboard HTTP server started at http://localhost:{self.port}")
            httpd.serve_forever()

    def start_ws_server(self):
        """Starts the WebSocket server event loop."""
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        
        start_server = websockets.serve(self.ws_handler, "localhost", self.ws_port)
        
        self.loop.run_until_complete(start_server)
        print(f"[*] Dashboard WebSocket server started at ws://localhost:{self.ws_port}/ws")
        self.loop.run_forever()

    def start(self):
        """
        Starts both HTTP and WebSocket servers in background threads.
        This allows the main IDS engine to continue running simultaneously.
        """
        # Start HTTP server thread
        http_thread = threading.Thread(target=self.start_http_server, daemon=True)
        http_thread.start()

        # Start WebSocket server thread
        ws_thread = threading.Thread(target=self.start_ws_server, daemon=True)
        ws_thread.start()

def start_server(alert_manager, port=8080):
    """Convenience helper function to instantiate and start the dashboard."""
    server = DashboardServer(alert_manager, port)
    server.start()
    return server