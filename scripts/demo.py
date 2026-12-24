"""Launch the local UI with persistent demo history and no model credentials."""
import sys

import demo_replay as demo


def main() -> None:
    demo.WORK = demo.ROOT / ".tmp" / "demo"
    demo.WORK.mkdir(parents=True, exist_ok=True)
    stack = demo.Stack(db_path=demo.WORK / "cases.db", case_path=demo.WORK / "cases.json")
    try:
        stack.start()
        code, health = demo.request(stack.node_base, "/api/python/health")
        if code != 200 or health.get("model_configured") or health.get("provider") != "offline":
            raise RuntimeError("Expected an offline Python service without live credentials")
        print("TracePilot  ", stack.node_base, flush=True)
        print("API docs    ", stack.python_base + "/docs", flush=True)
        if "--check" not in sys.argv:
            input("Press Enter to stop both servers. ")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        stack.stop()


if __name__ == "__main__":
    main()
