all: test-1a test-1b test-2 test-3a test-3b test-3c test-3d test-4a test-4b test-5a test-5b test-5c test-6a test-6b test-7 test-8 test-9

test-1a:
    python3 py_analyser.py slices/1-basic-flow/1a-basic-flow.py slices/1-basic-flow/1a-basic-flow.patterns.json 
    python3 validate.py -o output/1a-basic-flow.output.json -t slices/1-basic-flow/1a-basic-flow.output.json

test-1b:
    python3 py_analyser.py slices/1-basic-flow/1b-basic-flow.py slices/1-basic-flow/1b-basic-flow.patterns.json 
    python3 validate.py -o output/1b-basic-flow.output.json -t slices/1-basic-flow/1b-basic-flow.output.json

test-2:
    python3 py_analyser.py slices/2-expr-binary-ops/2-expr-binary-ops.py slices/2-expr-binary-ops/2-expr-binary-ops.patterns.json 
    python3 validate.py -o output/2-expr-binary-ops.output.json -t slices/2-expr-binary-ops/2-expr-binary-ops.output.json

test-3a:
    python3 py_analyser.py slices/3-expr/3a-expr-func-calls.py slices/3-expr/3a-expr-func-calls.patterns.json 
    python3 validate.py -o output/3a-expr-func-calls.output.json -t slices/3-expr/3a-expr-func-calls.output.json

test-3b:
    python3 py_analyser.py slices/3-expr/3b-expr-func-calls.py slices/3-expr/3b-expr-func-calls.patterns.json 
    python3 validate.py -o output/3b-expr-func-calls.output.json -t slices/3-expr/3b-expr-func-calls.output.json

test-3c:
    python3 py_analyser.py slices/3-expr/3c-expr-attributes.py slices/3-expr/3c-expr-attributes.patterns.json 
    python3 validate.py -o output/3c-expr-attributes.output.json -t slices/3-expr/3c-expr-attributes.output.json

test-3d:
    python3 py_analyser.py slices/3-expr/3d-expr-subscript.py slices/3-expr/3d-expr-subscript.patterns.json 
    python3 validate.py -o output/3d-expr-subscript.output.json -t slices/3-expr/3d-expr-subscript.output.json

test-4a:
    python3 py_analyser.py slices/4-conds-branching/4a-conds-branching.py slices/4-conds-branching/4a-conds-branching.patterns.json 
    python3 validate.py -o output/4a-conds-branching.output.json -t slices/4-conds-branching/4a-conds-branching.output.json

test-4b:
    python3 py_analyser.py slices/4-conds-branching/4b-conds-branching.py slices/4-conds-branching/4b-conds-branching.patterns.json 
    python3 validate.py -o output/4b-conds-branching.output.json -t slices/4-conds-branching/4b-conds-branching.output.json

test-5a:
    python3 py_analyser.py slices/5-loops/5a-loops-unfolding.py slices/5-loops/5a-loops-unfolding.patterns.json 
    python3 validate.py -o output/5a-loops-unfolding.output.json -t slices/5-loops/5a-loops-unfolding.output.json

test-5b:
    python3 py_analyser.py slices/5-loops/5b-loops-unfolding.py slices/5-loops/5b-loops-unfolding.patterns.json 
    python3 validate.py -o output/5b-loops-unfolding.output.json -t slices/5-loops/5b-loops-unfolding.output.json

test-5c:
    python3 py_analyser.py slices/5-loops/5c-loops-unfolding.py slices/5-loops/5c-loops-unfolding.patterns.json 
    python3 validate.py -o output/5c-loops-unfolding.output.json -t slices/5-loops/5c-loops-unfolding.output.json

test-6a:
    python3 py_analyser.py slices/6-sanitization/6a-sanitization.py slices/6-sanitization/6a-sanitization.patterns.json 
    python3 validate.py -o output/6a-sanitization.output.json -t slices/6-sanitization/6a-sanitization.output.json

test-6b:
    python3 py_analyser.py slices/6-sanitization/6b-sanitization.py slices/6-sanitization/6b-sanitization.patterns.json 
    python3 validate.py -o output/6b-sanitization.output.json -t slices/6-sanitization/6b-sanitization.output.json

test-7:
    python3 py_analyser.py slices/7-conds-implicit/7-conds-implicit.py slices/7-conds-implicit/7-conds-implicit.patterns.json 
    python3 validate.py -o output/7-conds-implicit.output.json -t slices/7-conds-implicit/7-conds-implicit.output.json

test-8:
    python3 py_analyser.py slices/8-loops-implicit/8-loops-implicit.py slices/8-loops-implicit/8-loops-implicit.patterns.json 
    python3 validate.py -o output/8-loops-implicit.output.json -t slices/8-loops-implicit/8-loops-implicit.output.json

test-9:
    python3 py_analyser.py slices/9-regions-guards/9-regions-guards.py slices/9-regions-guards/9-regions-guards.patterns.json 
    python3 validate.py -o output/9-regions-guards.output.json -t slices/9-regions-guards/9-regions-guards.output.json