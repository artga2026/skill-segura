import argparse, json, sys
from .core import audit_path, render

def main(argv=None):
    p = argparse.ArgumentParser(prog="skillsegura",
        description="Audita una skill de agente (SKILL.md + scripts) antes de instalarla.")
    p.add_argument("carpeta", help="carpeta de la skill a auditar")
    p.add_argument("--json", action="store_true", help="salida JSON")
    a = p.parse_args(argv)
    try:
        result = audit_path(a.carpeta)
    except FileNotFoundError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2) if a.json
          else render(result))
    return 1 if result["veredicto"] == "ROJO" else 0

if __name__ == "__main__":
    sys.exit(main())
