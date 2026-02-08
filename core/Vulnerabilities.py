import json
from typing import Dict, List
from collections import defaultdict
from core.MultiLabel import MultiLabel
from core.Vulnerability import Vulnerability


class Vulnerabilities:
    """
    Collects detected vulnerabilities with source, sink, line numbers, sanitizers, implicit/explicit.
    """
    
    def __init__(self) -> None:
        self._data: Dict[str, List[Vulnerability]] = defaultdict(list)

    def add_from_multilabel(self, multi_label: MultiLabel, sink_name=None, sink_line=None):
        if multi_label is None:
            print("MultiLabel is None, skipping...")
            return

        for pname in multi_label.patterns().keys():
            label = multi_label.get_pattern_label(pname)
            if label is None:
                continue

            for src in label.get_sources():
                for entry in label._map[src]:
                    src_line = entry.line
                    sanitizers = [[s, line] for s, line in entry.sanitizers] if entry.sanitizers else []

                    flow_type = "implicit" if entry.implicit else "explicit"
                    flow = [flow_type, sanitizers]

                    vulnerability = Vulnerability(
                        vulnerability=pname,
                        source=[src, src_line],
                        sink=[sink_name, sink_line] if sink_name else None,
                        flows=[flow]
                    )

                    existing = next(
                        (v for v in self._data[pname] if
                        v.source == vulnerability.source and v.sink == vulnerability.sink),
                        None
                    )

                    if existing:
                        # Only add the flow if it's not already present
                        if flow not in existing.flows:
                            existing.flows.append(flow)
                    else:
                        self._data[pname].append(vulnerability)

    def sorted_vulnerabilities(self) -> Dict[str, List[Vulnerability]]:
        """
        Return a dictionary of sorted vulnerabilities grouped by pattern name.
        Sorting is by sink line, then source line, and then pattern name.
        """
        sorted_data = {}
        for pname, vulnerabilities in self._data.items():
            sorted_data[pname] = sorted(
                vulnerabilities,
                key=lambda v: (
                    v.sink[1] if v.sink and len(v.sink) > 1 and v.sink[1] is not None else float("inf"),
                    v.source[1] if v.source and len(v.source) > 1 and v.source[1] is not None else float("inf"),
                    v.vulnerability
                )
            )
        return sorted_data

    def all_to_json(self) -> str:
        """
        Convert all vulnerabilities to JSON format grouped by pattern name.
        """
        # Create a counter for each vulnerability type
        vulnerability_counters = {}

        # Prepare the JSON output
        json_output = []
        for _, vulnerabilities in self.sorted_vulnerabilities().items():
            for v in vulnerabilities:
                # Generate a unique identifier for the vulnerability
                if v.vulnerability not in vulnerability_counters:
                    vulnerability_counters[v.vulnerability] = 1
                else:
                    vulnerability_counters[v.vulnerability] += 1

                unique_vulnerability_name = f"{v.vulnerability}_{vulnerability_counters[v.vulnerability]}"

                # Format the vulnerability as a dictionary
                json_output.append({
                    "vulnerability": unique_vulnerability_name,
                    "source": v.source,
                    "sink": v.sink,
                    "flows": v.flows
                })
        # Convert to JSON string
        return json.dumps(json_output, indent=4)

    def is_empty(self) -> bool:
        empty = len(self._data) == 0
        return empty

    def clear(self) -> None:
        self._data.clear()

    def __repr__(self) -> str:
        return f"Vulnerabilities({len(self._data)} occurrences)"