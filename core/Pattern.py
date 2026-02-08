# core/Pattern.py
from typing import Set

class Pattern:
    """
    Represents a vulnerability pattern: name, sources, sanitizers, sinks, implicit flag.
    """
    
    def __init__(self, name: str, sources: Set[str] = None,
                 sanitizers: Set[str] = None, sinks: Set[str] = None,
                 implicit: bool = False) -> None:
        self._name = name
        self._sources = set(sources or [])
        self._sanitizers = set(sanitizers or [])
        self._sinks = set(sinks or [])
        self._implicit = implicit
    
    @classmethod
    def from_dict(cls, data: dict):
        name = data.get("vulnerability")
        sources = data.get("sources", [])
        sanitizers = data.get("sanitizers", [])
        sinks = data.get("sinks", [])
        implicit_str = data.get("implicit", False)
        implicit = True if str(implicit_str).lower() in ["yes", "true"] else False
        pattern = cls(name, sources, sanitizers, sinks)
        pattern._implicit = implicit
        return pattern
    
    def name(self) -> str:
        return self._name
    
    def sources(self) -> Set[str]:
        return set(self._sources)
    
    def sanitizers(self) -> Set[str]:
        return set(self._sanitizers)
    
    def sinks(self) -> Set[str]:
        return set(self._sinks)
    
    def is_source(self, identifier: str) -> bool:
        return identifier in self._sources
    
    def is_sanitizer(self, identifier: str) -> bool:
        return identifier in self._sanitizers
    
    def is_sink(self, identifier: str) -> bool:
        return identifier in self._sinks
    
    def is_implicit(self) -> bool:
        return self._implicit
    
    def __repr__(self) -> str:
        return f"Pattern({self._name!r}, implicit={self._implicit})"
    
    def __eq__(self, other) -> bool:
        if not isinstance(other, Pattern):
            return NotImplemented
        return (self._name == other._name and
                self._sources == other._sources and
                self._sanitizers == other._sanitizers and
                self._sinks == other._sinks and
                self._implicit == other._implicit)
