from typing import List, Set, Dict
from core.Pattern import Pattern
from core.MultiLabel import MultiLabel
from core.Label import Label

class Policy:
    """
    Policy for vulnerability patterns: select patterns and detect illegal flows.
    """
    
    def __init__(self, patterns: List[Pattern]) -> None:
        self._patterns: Dict[str, Pattern] = {p.name(): p for p in patterns}
    
    def patterns(self) -> Dict[str, Pattern]:
        return dict(self._patterns)
    
    def patterns_with_source(self, identifier: str) -> Set[str]:
        sources = {pname for pname, p in self._patterns.items() if p.is_source(identifier)}
        return sources
    
    def patterns_with_sanitizer(self, identifier: str) -> Set[str]:
        sanitizers = {pname for pname, p in self._patterns.items() if p.is_sanitizer(identifier)}
        return sanitizers
    
    def patterns_with_sink(self, identifier: str) -> Set[str]:
        sinks = {pname for pname, p in self._patterns.items() if p.is_sink(identifier)}
        return sinks
    
    def illegal_flows(self, sink_identifier: str, multi_label: MultiLabel) -> MultiLabel:
        sink_patterns = sorted(self.patterns_with_sink(sink_identifier))
        filtered_patterns = [self._patterns[p] for p in sink_patterns]
        result = MultiLabel(filtered_patterns)

        for pattern in filtered_patterns:
            pname = pattern.name()
            label = multi_label.get_pattern_label(pname)
            if label is None:
                continue

            result_label = result.get_pattern_label(pname)
            if result_label is None:
                result_label = Label()
            
            for src in label.get_sources():
                for entry in label._map[src]:
                    src_sanitizers = entry.sanitizers
                    if src_sanitizers.isdisjoint(pattern.sanitizers()):
                        # Only add implicit flows if pattern is implicit, always add explicit flows
                        if not entry.implicit or pattern.is_implicit():
                            result_label.add_source(src, entry.line, entry.sanitizers, entry.implicit)
            if result_label.get_sources():
                result.set_pattern_label(pname, result_label)

        return result
    
    def __repr__(self) -> str:
        return f"Policy({list(self._patterns.keys())})"