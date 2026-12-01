#!/usr/bin/env python3
"""Inicia o Agente CTI: python run.py  →  http://127.0.0.1:8765"""
import sys

if sys.version_info < (3, 9):
    sys.exit("Python 3.9 ou superior é necessário.")

from cti_agent.server import serve

if __name__ == "__main__":
    serve()
