from typing import Set, Tuple

class Flow:
    """
    Represents a single entry for a source in a Label.
    Immutable and hashable to be used in sets.
    """
    def __init__(self, line: int, sanitizers: Set[Tuple[str, int]] = None, implicit: bool = False):
        self.line = line
        self.sanitizers = frozenset(sanitizers) if sanitizers else frozenset()
        self.implicit = implicit
    
    def add_sanitizer(self, sanitizer_name: str, line_no: int) -> "Flow":
        """
        Return a new SourceEntry with the sanitizer added.
        """
        new_sanitizers = set(self.sanitizers)
        new_sanitizers.add((sanitizer_name, line_no))
        return Flow(self.line, new_sanitizers, self.implicit)
    
    def __hash__(self):
        return hash((self.line, self.sanitizers, self.implicit))
    
    def __eq__(self, other):
        if not isinstance(other, Flow):
            return False
        return (self.line == other.line and 
                self.sanitizers == other.sanitizers and 
                self.implicit == other.implicit)
    
    def __repr__(self):
        return f"SourceEntry(line={self.line}, sanitizers={set(self.sanitizers)}, implicit={self.implicit})"
    
    def copy(self) -> "Flow":
        """
        Return a copy of the SourceEntry.
        """
        return Flow(self.line, set(self.sanitizers), self.implicit)
    
    def set_implicit(self, implicit: bool) -> None:
        """
        Return a new SourceEntry with the implicit flag set.
        """
        self.implicit = implicit