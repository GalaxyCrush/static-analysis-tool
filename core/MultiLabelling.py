from typing import Set, Dict, List, Optional, Tuple
from core.MultiLabel import MultiLabel
from core.Pattern import Pattern


class MultiLabelling:
    """
    Tracks variables -> MultiLabel.
    """
    
    def __init__(self, patterns: List[Pattern], initial: Optional[Dict[str, MultiLabel]] = None) -> None:
        self._patterns: Dict[str, Pattern] = {p.name(): p for p in patterns}
        self._map: Dict[str, Tuple[MultiLabel, bool]] = {}
        if initial:
            for var_name, ml in initial.items():
                self.set_multi_label(var_name, ml)

    def variables(self) -> Set[str]:
        return set(self._map.keys())
    
    def patterns(self) -> Dict[str, Pattern]:
        return dict(self._patterns)
    
    def get_multi_label(self, var_name: str) -> Optional[MultiLabel]:
        entry = self._map.get(var_name)
        ml = entry[0] if entry else None
        return ml
    
    def set_multi_label(self, var_name: str, multi_label: MultiLabel, initialized: bool = True) -> None:
        if not isinstance(multi_label, MultiLabel):
            raise TypeError("multi_label must be a MultiLabel")
        if set(multi_label.patterns().keys()) != set(self._patterns.keys()):
            raise ValueError("MultiLabel patterns differ from MultiLabelling patterns")
        self._map[var_name] = (multi_label.copy(), initialized)
    
    def is_initialized(self, var_name: str) -> bool:
        entry = self._map.get(var_name)
        initialized = entry[1] if entry else False
        return initialized
    
    def initialize_variable(self, var_name: str) -> None:
        entry = self._map.get(var_name)
        if entry:
            self._map[var_name] = (entry[0], True)
        else:
            print(f"Variable '{var_name}' not found to initialize")
    
    def copy(self) -> "MultiLabelling":
        new_ml = MultiLabelling(list(self._patterns.values()))
        for var_name, ml in self._map.items():
            new_ml.set_multi_label(var_name, ml[0], initialized=ml[1])
        return new_ml
    
    def combine_with(self, other: "MultiLabelling") -> "MultiLabelling":
        if set(self.patterns().keys()) != set(other.patterns().keys()):
            raise ValueError("Cannot combine MultiLabelling with different patterns")
        res = MultiLabelling(list(self._patterns.values()))
        all_vars = set(self.variables()) | set(other.variables())
        for var_name in all_vars:
            ml1 = self.get_multi_label(var_name)
            ml2 = other.get_multi_label(var_name)
            init1 = self.is_initialized(var_name)
            init2 = other.is_initialized(var_name)
            if ml1 and ml2:
                res.set_multi_label(var_name, ml1.combine(ml2), (init1 and init2))
            elif ml1:
                res.set_multi_label(var_name, ml1, False)
            elif ml2:
                res.set_multi_label(var_name, ml2, False)
        return res
    
    def remove_variable(self, var_name: str) -> None:
        if var_name in self._map:
            del self._map[var_name]
        else:
            print(f"Variable '{var_name}' not found to remove")
    
    def __repr__(self) -> str:
        return f"MultiLabelling(vars={len(self._map)}, patterns={list(self._patterns.keys())})"
    
    def __eq__(self, value: object) -> bool:
        if not isinstance(value, MultiLabelling):
            return False
        return self._map == value._map and self._patterns == value._patterns