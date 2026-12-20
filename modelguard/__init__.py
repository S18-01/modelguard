"""ModelGuard: supply chain security for machine learning model artifacts.

ModelGuard never loads, unpickles or executes a model. It reads bytes,
disassembles pickle opcodes with the standard library's pickletools, and
parses container formats (PyTorch zip, NumPy, safetensors, Keras) directly.
"""

__version__ = "0.1.0"
