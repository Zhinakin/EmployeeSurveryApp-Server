#!/usr/bin/python3.14
import importlib
import importlib.util
import subprocess
import sys
import threading
import webbrowser

# import-navn -> pip-pakke
REQUIRED = {
    "fastapi": "fastapi",
    "uvicorn": "uvicorn",
    "argon2": "argon2-cffi",
    "jwt": "pyjwt",
    "cryptography": "cryptography",
    "openpyxl": "openpyxl",
    "multipart": "python-multipart",
}


def missing_packages() -> list[str]:
    missing = [pip for module, pip in REQUIRED.items() if importlib.util.find_spec(module) is None]
    try:  # Windows har ingen tidszoner indbygget
        from zoneinfo import ZoneInfo
        ZoneInfo("Europe/Copenhagen")
    except Exception:
        missing.append("tzdata")
    return missing


def install(packages: list[str]) -> None:
    print("Installerer manglende pakker:", ", ".join(packages))
    command = [sys.executable, "-m", "pip", "install", *packages]
    try:
        subprocess.check_call(command)
    except subprocess.CalledProcessError:
        print("Prøver igen med --user ...")
        subprocess.check_call(command + ["--user"])
    importlib.invalidate_caches()


def main() -> None:
    missing = missing_packages()
    if missing:
        install(missing)
        still_missing = missing_packages()
        if still_missing:
            sys.exit("Kunne ikke installere: " + ", ".join(still_missing))

    import uvicorn
    from main import app

    threading.Timer(1.5, webbrowser.open, ["http://localhost:8000"]).start()
    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as error:
        print("\nFejl:", error)
        input("Tryk Enter for at lukke...")