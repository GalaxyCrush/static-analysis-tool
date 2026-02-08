# Python Static Analysis Tool for Web Vulnerability Detection


## About the Project

This project was developed as part of the **Software Security** course at Instituto Superior Técnico (IST). The tool implements a static analyzer that identifies security vulnerabilities in Python web applications by analyzing potentially dangerous information flows between untrusted data sources (_sources_) and sensitive functions (_sinks_).

###  Objectives

- **Vulnerability Detection**: Identify unsanitized data flows that can lead to vulnerabilities such as SQL Injection, XSS, Command Injection, etc.
- **Sanitization Analysis**: Verify if data passes through sanitization functions before reaching sensitive sinks
- **Implicit and Explicit Flows**: Support analysis of implicit control flows (through conditionals) and explicit flows (direct assignments)
- **Pattern-based Configuration**: Fully customizable analysis through JSON vulnerability patterns


## Installation and Usage

### Requirements

- Python >= 3.11.2 and <= 3.12
- Python standard library modules
- `astexport`

### Installation

```bash
# Clone the repository
git clone <repository-url>
cd static-analysis-tool

# Install dependencies (if needed)
pip install -r requirements.txt  # or uv sync
```

### Basic Usage

```bash
python py_analyser.py <path_to_slice.py> <path_to_patterns.json>
```

**Example:**
```bash
python py_analyser.py slices/1-basic-flow/1a-basic-flow.py slices/1-basic-flow/1a-basic-flow.patterns.json
```

The result will be saved in `./output/<slice_name>.output.json`

### Running Tests

The project includes a `justfile` with various test cases:

```bash
# Run all tests
just all

# Run specific tests
just test-1a    # Basic flow
just test-6a    # Sanitization
just test-7     # Implicit flows
```

### Result Validation

```bash
python validate.py -o output/<slice>.output.json -t slices/<path>/<slice>.output.json
```

## Main Components

### `Pattern`
Defines a vulnerability pattern with:
- **vulnerability**: Vulnerability name (e.g., "SQL Injection", "XSS")
- **sources**: Functions/attributes representing user input
- **sanitizers**: Functions that sanitize data
- **sinks**: Sensitive functions that should not receive untrusted data
- **implicit**: Flag to consider implicit flows

### `MultiLabelling`
Maintains the taint state of all variables during analysis. Each variable has a `MultiLabel` that tracks, for each vulnerability pattern, which sources contaminate the variable and which sanitizers it passed through.

### `Flow`
Represents a specific path from a source to a sink, including:
- Line where the source appears
- Applied sanitizers (name and line)
- Whether the flow is implicit or explicit

### `PyAnalyser`
Main class that:
1. Loads vulnerability patterns
2. Parses the Python slice into an AST
3. Visits AST nodes tracking taint propagation
4. Detects policy violations (source → sink without sanitization)
5. Generates JSON report

## Output Format

```json
[
  {
    "vulnerability": "XSS",
    "source": ["get", 1],
    "sink": ["mark_safe", 2],
    "flows": [
      ["explicit", []]
    ]
  },
  {
    "vulnerability": "SQL Injection",
    "source": ["request.form", 5],
    "sink": ["execute", 10],
    "flows": [
      ["explicit", [["escape_string", 7]]],
      ["implicit", []]
    ]
  }
]
```

### Interpretation:
- **vulnerability**: Type of detected vulnerability
- **source**: `[source_name, line]`
- **sink**: `[sink_name, line]`
- **flows**: List of found paths
  - `["explicit", []]`: Direct flow without sanitization ⚠️
  - `["explicit", [["escape", 7]]]`: Direct flow with sanitization at line 7 ✅
  - `["implicit", [...]]`: Flow through conditionals ⚠️

## Implemented Features

### Supported Python Constructs

**Expressions:**
- `Constant`: Constant values
- `Name`: Variables
- `BinOp`, `UnaryOp`: Binary and unary operations
- `BoolOp`, `Compare`: Boolean operations and comparisons
- `Call`: Function calls
- `Attribute`: Attribute access (e.g., `request.GET`)
- `Subscript`: Index/key access (e.g., `dict["key"]`)

**Statements:**
- `Expr`: Standalone expressions
- `Assign`: Assignments
- `If`: Conditionals
- `While`: While loops
- `For`: For loops

### Advanced Features

- **Order-Sensitive Flow Analysis**: The tool respects code execution order
- **Implicit Flows**: Detects contamination through conditionals when `implicit: "yes"`
- **Multiple Patterns**: Analyzes multiple vulnerabilities simultaneously
- **Attributes and Subscripts**: Supports `obj.attr` and `dict[key]`
- **Propagation in Operations**: Taint propagates through arithmetic operations and concatenations
- **Loop Unfolding**: Analyzes loop iterations

## Test Examples

### Test 1: Basic Flow

**Slice:**
```python
a = ""
b = c()
d(a)
e(b)
```

**Patterns:**
- Pattern A: source=`c`, sink=`e`
- Pattern B: source=`""` (empty constant), sink=`d`

**Result**: Detects both flows

### Test 6: Sanitization

**Slice:**
```python
a = b("ola")
c(a)
d = e(a) + a
z(f, a)
```

**Result**: Detects that `e()` sanitizes the flow to `d`, but another unsanitized flow also exists


## Authors

This project was developed by a group of 3 students for the **Software Security** course at **Instituto Superior Técnico** (2025/2026).

- João Pereira - ist1112175
- Martim Pereira - ist1112272
- Rodrigo Dias - ist199552
