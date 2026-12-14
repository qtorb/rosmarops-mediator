"""Load the pure modules of the integration without Home Assistant.

The package's __init__ imports Home Assistant; the modules tested here do not.
Registering an empty package with the right path lets `rosmarops_witness.chain`
and friends import normally.
"""
import sys
import types
from pathlib import Path

PKG = Path(__file__).resolve().parent.parent / "custom_components" / "rosmarops_witness"
mod = types.ModuleType("rosmarops_witness")
mod.__path__ = [str(PKG)]
sys.modules.setdefault("rosmarops_witness", mod)
