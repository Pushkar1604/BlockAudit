import re
import json
import os
from datetime import datetime
from typing import Dict, List, Any

class SmartContractAuditor:
    def __init__(self, rules_file="vulnerability_rules.json"):
        self.rules = self.load_rules(rules_file)
        self.findings = []
        self.contract_metrics = {
            'total_lines': 0,
            'functions_analyzed': 0,
            'vulnerabilities_found': 0
        }
    
    def load_rules(self, rules_file):
        """Load smart contract vulnerability detection rules"""
        default_rules = {
            "reentrancy": {
                "description": "Reentrancy vulnerability - state changes after external calls",
                "severity": "Critical",
                "patterns": [
                    r"\.call\.value\(.*\)\{.*\}\(.*\)",
                    r"\.send\(.*\)",
                    r"\.transfer\(.*\)"
                ],
                "conditions": ["state_change_after_call"]
            },
            "integer_overflow": {
                "description": "Integer overflow/underflow vulnerability",
                "severity": "High", 
                "patterns": [
                    r"(\w+)\s*[\+\-\*\/]\s*(\w+)",
                    r"\+\+",
                    r"--"
                ],
                "conditions": ["unchecked_arithmetic"]
            },
            "access_control": {
                "description": "Missing access control checks",
                "severity": "High",
                "patterns": [
                    r"function\s+(\w+)\s*\([^)]*\)\s*(?:public|external)[^{]*\{[^}]*\b(?:call|send|transfer|selfdestruct)\b"
                ],
                "conditions": ["no_modifier_check"]
            },
            "unchecked_calls": {
                "description": "Unchecked low-level calls",
                "severity": "Medium",
                "patterns": [
                    r"\.call\([^)]*\)\s*;",
                    r"\.send\([^)]*\)\s*;",
                    r"\.transfer\([^)]*\)\s*;"
                ],
                "conditions": ["no_return_check"]
            },
            "tx_origin": {
                "description": "Use of tx.origin for authentication",
                "severity": "Medium",
                "patterns": [
                    r"tx\.origin"
                ]
            },
            "block_dependency": {
                "description": "Dangerous block timestamp usage",
                "severity": "Medium", 
                "patterns": [
                    r"block\.timestamp",
                    r"now\s*[<>=]"
                ]
            }
        }
        
        try:
            with open(rules_file, 'r') as f:
                return json.load(f)
        except FileNotFoundError:
            return default_rules
    
    def parse_solidity_contract(self, contract_content):
        """Parse Solidity contract and extract structural information"""
        lines = contract_content.split('\n')
        self.contract_metrics['total_lines'] = len(lines)
        
        contract_info = {
            'functions': [],
            'modifiers': [],
            'state_variables': [],
            'inheritance': []
        }
        
        current_function = None
        brace_count = 0
        in_function = False
        
        for i, line in enumerate(lines):
            line = line.strip()
            
            # Detect function definitions
            function_match = re.match(r'function\s+(\w+)\s*\(([^)]*)\)', line)
            if function_match and not in_function:
                current_function = {
                    'name': function_match.group(1),
                    'parameters': function_match.group(2),
                    'start_line': i + 1,
                    'modifiers': [],
                    'visibility': 'internal'  # default
                }
                in_function = True
                
                # Extract visibility and modifiers
                if 'public' in line:
                    current_function['visibility'] = 'public'
                if 'external' in line:
                    current_function['visibility'] = 'external'
                if 'private' in line:
                    current_function['visibility'] = 'private'
            
            if in_function and current_function:
                brace_count += line.count('{') - line.count('}')
                
                if brace_count == 0 and line.startswith('}'):
                    current_function['end_line'] = i + 1
                    contract_info['functions'].append(current_function)
                    current_function = None
                    in_function = False
        
        return contract_info
    
    def detect_reentrancy(self, contract_content, functions):
        """Detect reentrancy vulnerabilities"""
        lines = contract_content.split('\n')
        
        for function in functions:
            if function['visibility'] in ['public', 'external']:
                function_code = '\n'.join(lines[function['start_line']-1:function['end_line']])
                
                # Check for external calls followed by state changes
                external_call_patterns = [
                    r'\.call\([^)]*\)',
                    r'\.send\([^)]*\)', 
                    r'\.transfer\([^)]*\)'
                ]
                
                for pattern in external_call_patterns:
                    if re.search(pattern, function_code):
                        # Look for state changes after the call
                        self.findings.append({
                            'type': 'Reentrancy',
                            'severity': 'Critical',
                            'description': 'Potential reentrancy vulnerability - external call followed by state changes',
                            'line': function['start_line'],
                            'function': function['name'],
                            'recommendation': 'Use Checks-Effects-Interactions pattern'
                        })
                        self.contract_metrics['vulnerabilities_found'] += 1
                        break
    
    def detect_integer_overflow(self, contract_content, functions):
        """Detect integer overflow/underflow vulnerabilities"""
        lines = contract_content.split('\n')
        
        arithmetic_operations = re.finditer(r'(\w+)\s*[\+\-\*\/]\s*(\w+)', contract_content)
        
        for match in arithmetic_operations:
            line_num = contract_content[:match.start()].count('\n') + 1
            operation = match.group(0)
            
            # Check if operation is in a function that doesn't use SafeMath
            function_context = None
            for function in functions:
                if function['start_line'] <= line_num <= function['end_line']:
                    function_context = function
                    break
            
            if function_context:
                function_code = '\n'.join(lines[function_context['start_line']-1:function_context['end_line']])
                if 'SafeMath' not in function_code and 'using SafeMath' not in contract_content:
                    self.findings.append({
                        'type': 'Integer Overflow/Underflow',
                        'severity': 'High',
                        'description': f'Unchecked arithmetic operation: {operation}',
                        'line': line_num,
                        'function': function_context['name'],
                        'recommendation': 'Use SafeMath library for arithmetic operations'
                    })
                    self.contract_metrics['vulnerabilities_found'] += 1
    
    def detect_access_control(self, contract_content, functions):
        """Detect missing access control mechanisms"""
        for function in functions:
            if function['visibility'] in ['public', 'external']:
                function_code = '\n'.join(contract_content.split('\n')[function['start_line']-1:function['end_line']])
                
                # Check for sensitive operations without access control
                sensitive_operations = [
                    r'selfdestruct',
                    r'\.transfer\([^)]*\)',
                    r'\.call\([^)]*value.*\)'
                ]
                
                has_access_control = any([
                    'onlyOwner' in function_code,
                    'require(' in function_code and 'msg.sender' in function_code,
                    'modifier' in str(function.get('modifiers', []))
                ])
                
                for operation in sensitive_operations:
                    if re.search(operation, function_code) and not has_access_control:
                        self.findings.append({
                            'type': 'Access Control',
                            'severity': 'High',
                            'description': f'Missing access control in function {function["name"]} with sensitive operation',
                            'line': function['start_line'],
                            'function': function['name'],
                            'recommendation': 'Add access control modifiers like onlyOwner'
                        })
                        self.contract_metrics['vulnerabilities_found'] += 1
                        break
    
    def run_analysis(self, contract_content):
        """Run complete security analysis on smart contract"""
        print("🔍 Analyzing smart contract...")
        
        contract_info = self.parse_solidity_contract(contract_content)
        self.contract_metrics['functions_analyzed'] = len(contract_info['functions'])
        
        # Run vulnerability detectors
        self.detect_reentrancy(contract_content, contract_info['functions'])
        self.detect_integer_overflow(contract_content, contract_info['functions'])
        self.detect_access_control(contract_content, contract_info['functions'])
        
        print(f"✅ Analysis complete. Found {len(self.findings)} vulnerabilities.")
    
    def generate_report(self, output_file="audit_report.json"):
        """Generate comprehensive audit report"""
        report = {
            'audit_date': datetime.now().isoformat(),
            'metrics': self.contract_metrics,
            'findings': self.findings,
            'summary': {
                'critical': len([f for f in self.findings if f['severity'] == 'Critical']),
                'high': len([f for f in self.findings if f['severity'] == 'High']),
                'medium': len([f for f in self.findings if f['severity'] == 'Medium']),
                'low': len([f for f in self.findings if f['severity'] == 'Low'])
            },
            'risk_score': self.calculate_risk_score()
        }
        
        with open(output_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"📊 Audit report generated: {output_file}")
        return report
    
    def calculate_risk_score(self):
        """Calculate overall risk score (0-100)"""
        severity_weights = {'Critical': 10, 'High': 7, 'Medium': 4, 'Low': 1}
        score = sum(severity_weights.get(f['severity'], 1) for f in self.findings)
        return min(score * 5, 100)  # Scale to 0-100

def analyze_contract_file(file_path):
    """Analyze a Solidity contract file"""
    auditor = SmartContractAuditor()
    
    try:
        with open(file_path, 'r') as f:
            contract_content = f.read()
        
        auditor.run_analysis(contract_content)
        report = auditor.generate_report()
        
        # Print summary
        print(f"\n📋 AUDIT SUMMARY:")
        print(f"Total Findings: {len(report['findings'])}")
        print(f"Risk Score: {report['risk_score']}/100")
        print(f"Critical: {report['summary']['critical']}")
        print(f"High: {report['summary']['high']}")
        print(f"Medium: {report['summary']['medium']}")
        
        if report['findings']:
            print(f"\n🚨 VULNERABILITIES FOUND:")
            for finding in report['findings']:
                print(f"  [{finding['severity']}] {finding['type']} in {finding['function']} (Line {finding['line']})")
        
    except FileNotFoundError:
        print(f"❌ Contract file not found: {file_path}")

def main():
    import argparse
    
    parser = argparse.ArgumentParser(description='Smart Contract Security Auditor')
    parser.add_argument('file', nargs='?', help='Solidity contract file to analyze')
    
    args = parser.parse_args()
    
    if args.file:
        analyze_contract_file(args.file)
    else:
        # Demo with sample contract
        print("No file provided. Running demo with sample contract...")
        sample_contract = """
pragma solidity ^0.8.0;

contract VulnerableBank {
    mapping(address => uint) public balances;
    
    function deposit() public payable {
        balances[msg.sender] += msg.value;
    }
    
    function withdraw(uint amount) public {
        require(balances[msg.sender] >= amount);
        msg.sender.call{value: amount}("");
        balances[msg.sender] -= amount;
    }
    
    function getBalance() public view returns (uint) {
        return address(this).balance;
    }
}
"""
        auditor = SmartContractAuditor()
        auditor.run_analysis(sample_contract)
        auditor.generate_report()

if __name__ == "__main__":
    main()