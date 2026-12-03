"""Loads config.yaml."""
import os

import yaml

DEFAULT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config.yaml")


def load(path=None):
    with open(path or DEFAULT, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["ports"] = {int(k): v for k, v in cfg["ports"].items()}
    return cfg
