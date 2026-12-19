<<<<<<< HEAD
#!/usr/bin/python3.14
import threading
import webbrowser

import uvicorn

from main import app

if __name__ == "__main__":
    threading.Timer(1.5, webbrowser.open, ["http://localhost:8000"]).start()
=======
#!/usr/bin/python3.14
import threading
import webbrowser

import uvicorn

from main import app

if __name__ == "__main__":
    threading.Timer(1.5, webbrowser.open, ["http://localhost:8000"]).start()
>>>>>>> origin/main
    uvicorn.run(app, host="127.0.0.1", port=8000)