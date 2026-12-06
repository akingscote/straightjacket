import pulumi

from straightjacket_engine_infra.config import Settings
from straightjacket_engine_infra.stack import EngineStack

engine = EngineStack(Settings.from_pulumi())
for name, value in engine.outputs.items():
    pulumi.export(name, value)
