"""别名模块：受控包领域服务的短路径入口。"""
from __future__ import annotations

from app.services.controlled_package import (
    ControlledPackageService,
    PipelineGate,
    controlled_package_service,
)
from app.services.controlled_security import SECRET_MARKER, ControlledError

ControlledService = ControlledPackageService
controlled_service = controlled_package_service

__all__ = [
    "ControlledPackageService",
    "ControlledService",
    "controlled_package_service",
    "controlled_service",
    "PipelineGate",
    "ControlledError",
    "SECRET_MARKER",
]
