from typing import Dict, List, Set, Tuple, Optional
from core.Flow import Flow

class Label:
    """
    Represents integrity / taint information for a single variable/expression.
    
    Tracks, per source:
      - the line number where the source appears
      - the sanitizers applied (with line numbers)
      - whether the flow is implicit or explicit
    """
    
    def __init__(self) -> None:
        """
        Initialize an empty Label.
        """
        # _map[source_name] -> Set[SourceEntry]
        self._map: Dict[str, Set[Flow]] = {}

    def copy(self) -> "Label":
        """
        Return a deep copy of the Label.
        """
        new_label = Label()
        for src, entries in self._map.items():
            # SourceEntry is immutable, so we can reuse the objects
            new_label._map[src] = set((entry.copy() for entry in entries))
        return new_label
    
    def add_source(self, source_name: str, line_no: int, sanitizers: set = None, implicit: bool = False) -> None:
        if sanitizers is None:
            sanitizers = set()
        if source_name not in self._map:
            self._map[source_name] = set()
        
        entry = Flow(line_no, sanitizers, implicit)
        self._map[source_name].add(entry)
    
    def add_sanitizer_for_source(self, source_name: str, sanitizer_name: str, line_no: int) -> None:
        """
        Record that a sanitizer intercepted a flow from a given source.
        
        Args:
            source_name: Name of the source.
            sanitizer_name: Name of the sanitizer function.
            line_no: Line number where sanitizer is applied.
        """
        if source_name not in self._map:
            self._map[source_name] = set()
        
        # Create new entries with the sanitizer added
        updated_entries = set()
        for entry in self._map[source_name]:
            updated_entries.add(entry.add_sanitizer(sanitizer_name, line_no))
        self._map[source_name] = updated_entries

    def get_sources(self) -> List[str]:
        """
        Return the set of source names.
        """
        return list(self._map.keys())
    
    def get_sanitizers_for_source(self, source_name: str) -> Set[Tuple[str, int]]:
        """
        Return the set of sanitizers (with line numbers) applied to a source.
        """
        entries = self._map.get(source_name, set())
        all_sanitizers = set()
        for entry in entries:
            all_sanitizers.update(entry.sanitizers)
        return all_sanitizers
    
    def get_source_line(self, source_name: str) -> Optional[int]:
        """
        Return the line number of a source, or None if not present.
        """
        entries = self._map.get(source_name, set())
        if entries:
            # Return the line of the first entry (arbitrary choice)
            return next(iter(entries)).line
        return None
    
    def is_implicit(self, source_name: str) -> bool:
        """
        Return True if the source flow is implicit.
        """
        entries = self._map.get(source_name, set())
        return any(entry.implicit for entry in entries)
    
    def combine(self, other: "Label") -> "Label":
        """
        Combine this Label with another Label, returning a new Label.
        """
        combined = self.copy()

        for src, right_entries in other._map.items():
            if src not in combined._map:
                combined._map[src] = set(right_entries)
            else:
                combined._map[src].update(right_entries)

        return combined
    
    def __repr__(self) -> str:
        return f"Label({self._map})"
    
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Label):
            return NotImplemented
        return self._map == other._map