#!/usr/bin/python3.14
import threading
import webbrowser

import uvicorn

from main import app

if __name__ == "__main__":
    threading.Timer(1.5, webbrowser.open, ["http://localhost:8000"]).start()
    uvicorn.run(app, host="0.0.0.0", port=8000)