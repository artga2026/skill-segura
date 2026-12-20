"""Cuenta lineas, palabras y caracteres de un texto local."""
import sys
from pathlib import Path


def main():
    texto = Path(sys.argv[1]).read_text(encoding="utf-8")
    print(f"lineas: {len(texto.splitlines())}")
    print(f"palabras: {len(texto.split())}")
    print(f"caracteres: {len(texto)}")


if __name__ == "__main__":
    main()
