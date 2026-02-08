import sys
import os
import json
import ast
from typing import List, Dict, Optional

import argparse

from core.Pattern import Pattern
from core.Policy import Policy
from core.MultiLabel import MultiLabel
from core.MultiLabelling import MultiLabelling
from core.Vulnerabilities import Vulnerabilities

class PyAnalyser():
    def __init__(self) -> None:
        self.patterns: list[Pattern] = []
        self.policy: Optional[Policy] = None
        self.vulnerabilities: Vulnerabilities = Vulnerabilities()
        self.vars_taint: Optional[MultiLabelling] = None

    def load_patterns(self, pattern_path: str) -> None:
        with open(pattern_path, 'r', encoding='utf-8') as f:
            pattern_data: List[Dict] = json.load(f)
            
        self.patterns = [Pattern.from_dict(p) for p in pattern_data]
        self.policy = Policy(self.patterns)

    # ------------------------------------------------------------ #
    #                          ANALYSE                             #
    # ------------------------------------------------------------ #
    def analyse(self, slice_path: str) -> None:
        with open(slice_path, "r") as f:
            slice_code: str = f.read()
        
        try:
            tree: ast.AST = ast.parse(slice_code)
        except SyntaxError as e:
            print(f"Syntax error while parsing slice: {e}")
            return
                
        self.vars_taint = MultiLabelling(self.patterns)
        self.visit_node(tree)

    # ------------------------------------------------------------ #
    #                     Visitor Entry Point                      #
    # ------------------------------------------------------------ #
    def visit_node(self, node, pc_ml: MultiLabel = None) -> None:
         match node:
            case ast.Module():
                for stmt in node.body:
                    self.visit_node(stmt, pc_ml)
            case ast.Expr():
                self.visit_node(node.value, pc_ml)
            case ast.Assign():
                self._handle_assign(node, pc_ml)
            case ast.Call():
                self._handle_call(node, pc_ml)
            case ast.If():
                self._handle_if(node, pc_ml)
            case ast.While():
                self._handle_while(node, pc_ml)
            case ast.For():
                self._handle_for(node, pc_ml)
            case list():
                for stmt in node:
                    self.visit_node(stmt, pc_ml)
            case _:
                print(f"Unhandled AST node type: {type(node).__name__} at line {getattr(node, 'lineno', 'N/A')}")

    # ------------------------------------------------------------ #
    #                       Handler Methods                        #
    # ------------------------------------------------------------ #
    def _handle_assign(self, node: ast.Assign, pc_ml: MultiLabel = None) -> None:
        if self.vars_taint is None:
            return
        
        if self.policy is None:
            return
        
        if len(node.targets) != 1:
            print(f"Multiple assignment targets not handled at line {node.lineno}")
            return
        
        target: ast.expr = node.targets[0]
        
        if isinstance(target, ast.Subscript):
            self._handle_subscript_assign(node, target, pc_ml)
            return
        
        var_name = self._get_dotted_name(target)
        if var_name is None:
            print(f"Unable to determine variable name for assignment at line {node.lineno}")
            return
        
        base_name = None
        attribute_name = var_name
        if isinstance(target, ast.Attribute):
            base_name = self._get_dotted_name(target.value)
            attribute_name = target.attr
        
        rhs_ml: MultiLabel = self._eval_expr(node.value, pc_ml)
        
        if pc_ml:
            rhs_ml = rhs_ml.combine(pc_ml)
            
        self.vars_taint.set_multi_label(var_name, rhs_ml)
        illegal_ml = self.policy.illegal_flows(attribute_name, rhs_ml) 
        if not illegal_ml.is_empty():
            self.vulnerabilities.add_from_multilabel(illegal_ml, attribute_name, node.lineno)  
        
        if base_name:
            illegal_ml = self.policy.illegal_flows(base_name, rhs_ml) 
            if not illegal_ml.is_empty():
                self.vulnerabilities.add_from_multilabel(illegal_ml, base_name, node.lineno)
            
    def _handle_subscript_assign(self, node: ast.Assign, target: ast.Subscript, pc_ml: MultiLabel = None) -> None:
        
        if self.vars_taint is None:
            return
        
        container_name = self._get_dotted_name(target.value)
        index_ml = self._eval_expr(target.slice, pc_ml)
        rhs_ml = self._eval_expr(node.value, pc_ml)
        combined_ml = rhs_ml.combine(index_ml)       
        
        if pc_ml:
            combined_ml = combined_ml.combine(pc_ml)
        
        subscript_name = self._get_subscript_name(target)
        if subscript_name:
            self.vars_taint.set_multi_label(subscript_name, rhs_ml, True)
            
        if self.policy:
            container_ml = self._eval_expr(target.value, pc_ml)
            combined_ml_2 = container_ml.combine(combined_ml)
            if container_name is None:
                return
            illegal_ml = self.policy.illegal_flows(container_name, combined_ml_2)
            if not illegal_ml.is_empty():
                self.vulnerabilities.add_from_multilabel(illegal_ml, container_name, node.lineno)         
            
            self.vars_taint.set_multi_label(container_name, container_ml.combine(combined_ml), True)
    
    def _handle_call(self, node: ast.Call, pc_ml: MultiLabel = None) -> MultiLabel:
        
        if not (self.policy and self.vars_taint):
            raise ValueError("Policy and vars_taint must be initialized to handle function calls.")

        func_name = getattr(node.func, 'id', None) if isinstance(node.func, ast.Name) else self._get_dotted_name(node.func)
        
        if not func_name:
            raise ValueError("Function name could not be determined from the AST node.")
        
        base_name = None
        method_name = func_name
        if isinstance(node.func, ast.Attribute):
            base_name = self._get_dotted_name(node.func.value)
            method_name = node.func.attr
        
        combined_ml = MultiLabel(self.patterns)
        
        for arg in node.args:
            arg_ml = self._eval_expr(arg, pc_ml) 
            combined_ml = combined_ml.combine(arg_ml)
                    
        sanitizer_patterns = self.policy.patterns_with_sanitizer(method_name)
        if sanitizer_patterns:
            combined_ml.add_sanitizer(method_name, node.lineno)
            
        source_patterns = self.policy.patterns_with_source(method_name)
        if source_patterns:
            for source in source_patterns:
                combined_ml.add_source(source, method_name, node.lineno)
                
        if base_name:
            sanitizer_patterns = self.policy.patterns_with_sanitizer(base_name)
            if sanitizer_patterns:
                combined_ml.add_sanitizer(base_name, node.lineno)
                
            source_patterns = self.policy.patterns_with_source(base_name)
            if source_patterns:
                for source in source_patterns:
                    combined_ml.add_source(source, base_name, node.lineno)
            
            ml = self.vars_taint.get_multi_label(base_name)
            initialized = self.vars_taint.is_initialized(base_name)
            if not initialized:
                uninit_ml = MultiLabel(self.patterns)
                uninit_ml.add_source_to_all(base_name, node.lineno)
                if ml is not None:
                    ml = ml.combine(uninit_ml)
                else:
                    ml = uninit_ml
                combined_ml = combined_ml.combine(ml)
                
        if pc_ml:
            combined_ml = combined_ml.combine(pc_ml)
            
        illegal_ml = self.policy.illegal_flows(method_name, combined_ml)
        if not illegal_ml.is_empty():
            self.vulnerabilities.add_from_multilabel(illegal_ml, method_name, node.lineno)
            
        if base_name: 
            illegal_ml = self.policy.illegal_flows(base_name, combined_ml)
            if not illegal_ml.is_empty():
                self.vulnerabilities.add_from_multilabel(illegal_ml, base_name, node.lineno)   
            
        return combined_ml
    
    def _handle_if(self, node: ast.If, pc_ml: MultiLabel = None) -> None:
        
        if self.vars_taint is None:
            return
        
        cond_ml = self._eval_expr(node.test, pc_ml)
        cond_ml.mark_all_implicit()        
        original_taint = self.vars_taint.copy()
        
        # Push current condition taint
        new_pc_ml = cond_ml if pc_ml is None else pc_ml.combine(cond_ml)
        
        # set MultiLabelling as original for body
        self.vars_taint = original_taint.copy()
        self.visit_node(node.body, new_pc_ml)
        then_taint = self.vars_taint.copy()
        
        # reset MultiLabelling as original for orelse
        self.vars_taint = original_taint.copy()
        self.visit_node(node.orelse, new_pc_ml)
        else_taint = self.vars_taint.copy()
        
        # combine then and else taints so that both affect the final taint        
        merged_taint = then_taint.combine_with(else_taint) if then_taint and else_taint else then_taint or else_taint
        self.vars_taint = merged_taint
        
    def _handle_while(self, node: ast.While, pc_ml: MultiLabel = None) -> None:
        
        if self.vars_taint is None:
            return
        
        original_taint = self.vars_taint.copy()
        taint_states = [original_taint.copy()]
        
        while True:
            cond_ml = self._eval_expr(node.test, pc_ml)
            cond_ml.mark_all_implicit()
            new_pc_ml = cond_ml if pc_ml is None else pc_ml.combine(cond_ml)
            
            # copy taint state for this iteration
            self.vars_taint = taint_states[-1].copy()
            self.visit_node(node.body, new_pc_ml)
            current_taint = self.vars_taint.copy()
            taint_states.append(current_taint)
                        
            # Check for convergence
            # if any(current_taint == ts for ts in taint_states[:-1]):
            #     print(f"For loop converged after {len(taint_states)-1} iterations")
            #     break
            
            can_exit = False
            for ts in taint_states[:-1]:
                if current_taint == ts:
                    can_exit = True
                    break
            if can_exit:
                break
        # Merge all taint states from iterations
        merged_taint = taint_states[0]
        for ts in taint_states[1:]:
            merged_taint = merged_taint.combine_with(ts)
        self.vars_taint = merged_taint

    def _handle_for(self, node: ast.For, pc_ml: MultiLabel = None) -> None:
        if self.vars_taint is None:
            return

        original_taint = self.vars_taint.copy()
        taint_states = [original_taint.copy()]

        loop_var = self._get_dotted_name(node.target)

        while True:
            print(ast.dump(node.iter))
            iter_ml = self._eval_expr(node.iter, pc_ml)
            iter_ml.mark_all_implicit()
            print(iter_ml)
            
            new_pc_ml = iter_ml if pc_ml is None else pc_ml.combine(iter_ml)

            self.vars_taint = taint_states[-1].copy()

            if loop_var:
                self.vars_taint.set_multi_label(loop_var, iter_ml, initialized=True)
            self.visit_node(node.body, new_pc_ml)
            current_taint = self.vars_taint.copy()
            taint_states.append(current_taint)
            
            if any(current_taint == ts for ts in taint_states[:-1]):
                break

        merged_taint = taint_states[0]

        for ts in taint_states[1:]:
            merged_taint = merged_taint.combine_with(ts)
        
        if loop_var:
            merged_taint.remove_variable(loop_var)
        else:
            print(f"Could not determine loop variable name to remove from taint mapping.")
        self.vars_taint = merged_taint

    # ------------------------------------------------------------ #
    #                       Helper Methods                         #
    # ------------------------------------------------------------ #    
    
    def _get_subscript_name(self, target: ast.Subscript) -> str:
        # Get container name
        if isinstance(target.value, ast.Name):
            container = target.value.id
        else:
            container = ast.unparse(target.value) if hasattr(ast, "unparse") else ast.dump(target.value)
        # Get index expression as string
        if hasattr(ast, "unparse"):
            index_str = ast.unparse(target.slice)
        else:
            index_str = ast.dump(target.slice)
        return f"{container}[{index_str}]"
    
    def _get_dotted_name(self, node: ast.AST) -> Optional[str]:
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(cur.id)
        else:
            return None
        parts.reverse()
        return ".".join(parts)
    
    def _eval_expr(self, node: ast.expr, pc_ml: MultiLabel = None) -> MultiLabel:
        if self.vars_taint is None:
            return MultiLabel(self.patterns)

        match node:
            case ast.Name():
                var_name = node.id
                ml = self.vars_taint.get_multi_label(var_name)
                initialized = self.vars_taint.is_initialized(var_name)
                if not initialized:
                    uninit_ml = MultiLabel(self.patterns)
                    uninit_ml.add_source_to_all(var_name, node.lineno)
                    if ml:
                        ml = ml.combine(uninit_ml)
                    else:
                        ml = uninit_ml
                else:
                    ml = ml.copy() if ml else MultiLabel(self.patterns)
                    if self.patterns:
                        for p in self.patterns:
                            try:
                                sources = p.sources()
                            except Exception:
                                sources = getattr(p, 'sources', [])
                            if var_name in sources:
                                ml.add_source(p.name(), var_name, node.lineno)
                                break
                if pc_ml:
                    ml = ml.combine(pc_ml)
                return ml
            case ast.Call():
                return self._handle_call(node, pc_ml)
            case ast.Attribute():                
                var_name = self._get_dotted_name(node)
                
                if var_name is None:
                    return MultiLabel(self.patterns)
                
                base_ml = self._eval_expr(node.value, pc_ml)
                attr_ml = self.vars_taint.get_multi_label(var_name)
                initialized = self.vars_taint.is_initialized(var_name)
                
                if not initialized:
                    uninit_ml = MultiLabel(self.patterns)
                    uninit_ml.add_source_to_all(var_name, node.lineno)
                    if attr_ml:
                        attr_ml = attr_ml.combine(uninit_ml)
                    else:
                        attr_ml = uninit_ml
                else:
                    attr_ml = attr_ml.copy() if attr_ml else MultiLabel(self.patterns)
                    if self.patterns:
                        for p in self.patterns:
                            try:
                                sources = p.sources()
                            except Exception:
                                sources = getattr(p, 'sources', [])
                            if var_name in sources:
                                attr_ml.add_source(p.name(), var_name, node.lineno)
                                break
                
                if pc_ml:
                    attr_ml = attr_ml.combine(pc_ml)
                            
                combined_ml = base_ml.combine(attr_ml)
                return combined_ml              
            case ast.Subscript():
                container_ml = self._eval_expr(node.value, pc_ml)
                index_ml = self._eval_expr(node.slice, pc_ml)
                combined_ml = container_ml.combine(index_ml)
                return combined_ml
            case ast.Constant():
                return MultiLabel(self.patterns)
            case ast.BinOp():
                left_ml = self._eval_expr(node.left, pc_ml)
                right_ml = self._eval_expr(node.right, pc_ml)
                combined_ml = left_ml.combine(right_ml)
                return combined_ml
            case ast.UnaryOp():
                return self._eval_expr(node.operand, pc_ml)
            case ast.Compare():
                ml = self._eval_expr(node.left, pc_ml)
                for comp in node.comparators:
                    ml = ml.combine(self._eval_expr(comp, pc_ml))
                return ml
            case ast.IfExp():
                cnd_ml = self._eval_expr(node.test, pc_ml)
                cnd_ml.mark_all_implicit()
                
                then_ml = self._eval_expr(node.body, pc_ml)
                else_ml = self._eval_expr(node.orelse, pc_ml)
                
                combined_ml = then_ml.combine(else_ml).combine(cnd_ml)
                if pc_ml:
                    combined_ml = combined_ml.combine(pc_ml)
                return combined_ml
                
            case _:
                return MultiLabel(self.patterns)


def main() -> None:
    parser = argparse.ArgumentParser(description="Python Analiser")
    parser.add_argument("slice_path", type=str, help="Path to slice file")
    parser.add_argument("pattern_path", type=str, default="patterns.json", help="Path to pattern file")
    args = parser.parse_args()
    
    slice_filename: str = os.path.basename(args.slice_path)
    slice_name: str = os.path.splitext(slice_filename)[0]
    
    
    
    if not os.path.isfile(args.slice_path):
        print(f"Slice file not found: {args.slice_path}")
        sys.exit(1)
    if not os.path.isfile(args.pattern_path):
        print(f"Pattern file not found: {args.pattern_path}")
        sys.exit(1)
    
    analyser : PyAnalyser = PyAnalyser()
    analyser.load_patterns(args.pattern_path)
    analyser.analyse(args.slice_path)
    
    output_dir: str = "./output"
    os.makedirs(output_dir, exist_ok=True)
    
    output_file_path: str = os.path.join(output_dir, f"{slice_name}.output.json")
    
    output_data = analyser.vulnerabilities.all_to_json()
    with open(output_file_path, "w", encoding="utf-8") as f:
        json.dump(json.loads(output_data), f, indent=4)
    print(f"Analysis complete. Output written to: {output_file_path}")

if __name__ == "__main__":
    main()