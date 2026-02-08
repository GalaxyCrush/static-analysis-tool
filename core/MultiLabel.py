from typing import Dict, List, Optional
from core.Label import Label
from core.Pattern import Pattern


class MultiLabel:
    """
    Tracks labels for multiple vulnerability patterns at the same time.
    Internally maps pattern_name -> Label.
    """
    
    def __init__(self, patterns: List[Pattern]) -> None:
        """
        Args:
            patterns: List of Pattern objects.
        """
        self._patterns: Dict[str, Pattern] = {p.name(): p for p in patterns}
        self._labels: Dict[str, Label] = {p.name(): Label() for p in patterns}
        
    def is_empty(self) -> bool:
        """
        Check if the MultiLabel contains any labels with sources.
        """
        for pname, label in self._labels.items():
            if label.get_sources():  # Check if the label has any sources
                return False
        return True
    
    def patterns(self) -> Dict[str, Pattern]:
        """
        Return a copy of pattern mapping.
        """
        return dict(self._patterns)
    
    def get_pattern_label(self, pattern_name: str) -> Optional[Label]:
        """
        Return a copy of the Label for the pattern, or None.
        """
        label = self._labels.get(pattern_name)
        return label.copy() if label else None
    
    def set_pattern_label(self, pattern_name: str, label: Label) -> None:
        """
        Set the Label for a pattern (copying it).
        """
        self._labels[pattern_name] = label.copy()
    
    def add_source_to_all(self, identifier: str, line_no: int, sanitizers: set = None, implicit: bool = False) -> None:
        """
        Add a source to all patterns where it is declared a source.
        """
        if sanitizers is None:
            sanitizers = set()
        for pname in self._patterns.keys():
            self._labels[pname].add_source(identifier, line_no, sanitizers, implicit)
            
    def add_source(self, pattern_name: str, identifier: str, line_no: int, sanitizers: set = None, implicit: bool = False) -> None:
        """
        Add a source to a specific pattern.
        """
        if sanitizers is None:
            sanitizers = set()
        if pattern_name in self._labels:
            self._labels[pattern_name].add_source(identifier, line_no, sanitizers, implicit)
    
    def mark_all_implicit(self):
        """
        Mark all entries in all pattern labels as implicit,
        and remove entries from patterns that do not allow implicit flows.
        """
        for pname, label in list(self._labels.items()):
            pattern = self._patterns[pname]
            if pattern.is_implicit():
                for src in label.get_sources():
                    entries = label._map[src]
                    for entry in entries:
                        entry.implicit = True
                    # seen = set()
                    # unique_entries = []
                    # for entry in entries:
                    #     # Convert sets to frozensets to make them hashable
                    #     entry_tuple = tuple(sorted(
                    #         (k, frozenset(v) if isinstance(v, set) else v) 
                    #         for k, v in entry.items() if k != 'implicit'
                    #     ))
                    #     if entry_tuple not in seen:
                    #         seen.add(entry_tuple)
                    #         unique_entries.append(entry)
                    # label._map[src] = unique_entries
            else:
                label._map.clear()
            
        
        
    
    def get_sources(self) -> List[str]:
        """
        Return a list of all unique sources from all patterns in this MultiLabel.
        """
        sources = set()
        for label in self._labels.values():
            sources.update(label.get_sources())
        return list(sources)
    
    def add_sanitizer(self, identifier: str, line_no: int) -> None:
        """
        Add a sanitizer to existing sources for all patterns where it is declared a sanitizer.
        """
        for pname, pattern in self._patterns.items():
            if pattern.is_sanitizer(identifier):
                label = self._labels[pname]
                for src in label.get_sources():
                    label.add_sanitizer_for_source(src, identifier, line_no)
    
    def combine(self, other: "MultiLabel") -> "MultiLabel":
        """
        Combine two MultiLabels with the same patterns, returning a new MultiLabel.
        - Start with a copy of self
        - Add entries from other that are not duplicates
        - Ensure entries from the left MultiLabel (self) appear first
        """
        if set(self._patterns.keys()) != set(other.patterns().keys()):
            raise ValueError("Cannot combine MultiLabels with different patterns")
        # Start with a copy of self
        combined = self.copy()

        # Add entries from other
        for pname in other.patterns().keys():
            right_label = other.get_pattern_label(pname)
            if right_label is None:
                raise ValueError(f"Missing label for pattern {pname}")

            # Combine the right label into the existing label in combined
            combined_label = combined.get_pattern_label(pname)
            if combined_label is None:
                raise ValueError(f"Missing label for pattern {pname} in combined MultiLabel")
            combined_label = combined_label.combine(right_label)
            combined.set_pattern_label(pname, combined_label)

        return combined
    
    def copy(self) -> "MultiLabel":
        """
        Return a deep copy of this MultiLabel.
        """
        new_ml = MultiLabel(list(self._patterns.values()))
        for pname, label in self._labels.items():
            new_ml.set_pattern_label(pname, label)
        return new_ml
    
    def __repr__(self) -> str:
        return f"MultiLabel({self._labels})"
    
    def set_label(self, labels: Dict[str, Label]) -> None:
        self._labels = {pname: labels[pname].copy() for pname in self._patterns.keys()}
        
        
    
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MultiLabel):
            return NotImplemented
        return self._patterns == other._patterns and self._labels == other._labels