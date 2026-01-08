#!/usr/bin/env python3
"""
GenAI Security Risk Scorer
Automates risk assessment based on YAML checklist responses
Calculates 0-100 risk score with compliance gap analysis
"""

import yaml
import os
import sys
from pathlib import Path
from typing import Dict, List, Any
import argparse
from datetime import datetime

class RiskScorer:
    def __init__(self, assessments_dir: str = "assessments"):
        self.assessments_dir = Path(assessments_dir)
        self.assessments = self._load_assessments()
        
        # Severity weights
        self.severity_weights = {
            "CRITICAL": 1.0,
            "HIGH": 0.75,
            "MEDIUM": 0.5,
            "LOW": 0.25
        }
        
    def _load_assessments(self) -> Dict[str, Dict]:
        """Load all YAML assessment files"""
        assessments = {}
        
        if not self.assessments_dir.exists():
            print(f"Warning: Assessments directory not found: {self.assessments_dir}")
            return assessments
            
        for yaml_file in self.assessments_dir.glob("*.yml"):
            try:
                with open(yaml_file, 'r', encoding='utf-8') as f:
                    data = yaml.safe_load(f)
                    assessment_id = data['assessment']['id']
                    assessments[assessment_id] = data
            except Exception as e:
                print(f"Error loading {yaml_file}: {e}")
                
        return assessments
    
    def calculate_risk_score(self, responses: Dict[str, Dict[str, Any]]) -> Dict:
        """
        Calculate overall risk score based on responses
        
        Args:
            responses: {
                'LLM01': {
                    'Q01': {'answer': 'yes', 'notes': '...'},
                    'Q02': {'answer': 'no', 'notes': '...'}
                }
            }
        
        Returns:
            {
                'overall_score': 58,
                'risk_rating': 'HIGH',
                'category_scores': {...},
                'control_gaps': [...],
                'compliance_gaps': {...}
            }
        """
        
        total_weighted_score = 0
        max_possible_score = 0
        category_scores = {}
        control_gaps = []
        compliance_gaps = {}
        
        for assessment_id, assessment in self.assessments.items():
            if assessment_id not in responses:
                continue
                
            assessment_data = assessment['assessment']
            severity = assessment_data.get('severity', 'MEDIUM')
            severity_weight = self.severity_weights.get(severity, 0.5)
            
            # Calculate score for this assessment
            questions = assessment.get('assessment_questions', [])
            if not questions:
                continue
                
            assessment_score = 0
            assessment_max = 0
            
            for question in questions:
                q_id = question['id']
                q_weight = question.get('weight', 5)
                risk_multiplier = question.get('risk_multiplier', 1.0)
                
                assessment_max += q_weight * severity_weight * risk_multiplier
                
                if q_id in responses[assessment_id]:
                    answer = responses[assessment_id][q_id].get('answer', 'no')
                    
                    if answer.lower() in ['yes', 'implemented', 'complete']:
                        # Full points for positive answer
                        assessment_score += q_weight * severity_weight * risk_multiplier
                    elif answer.lower() in ['partial', 'in-progress']:
                        # Half points for partial implementation
                        assessment_score += (q_weight * severity_weight * risk_multiplier) * 0.5
                        control_gaps.append({
                            'assessment': assessment_id,
                            'question': q_id,
                            'issue': question['question'],
                            'status': 'Partially Implemented',
                            'priority': severity
                        })
                    else:
                        # No points for negative answer
                        control_gaps.append({
                            'assessment': assessment_id,
                            'question': q_id,
                            'issue': question['question'],
                            'status': 'Not Implemented',
                            'priority': severity,
                            'required_controls': question.get('required_controls', [])
                        })
            
            # Store category score
            category_scores[assessment_id] = {
                'name': assessment_data['name'],
                'score': round((assessment_score / assessment_max * 100) if assessment_max > 0 else 0, 1),
                'severity': severity
            }
            
            total_weighted_score += assessment_score
            max_possible_score += assessment_max
            
            # Check compliance gaps
            compliance_mapping = assessment.get('compliance_mapping', {})
            for framework, requirements in compliance_mapping.items():
                if framework not in compliance_gaps:
                    compliance_gaps[framework] = []
                
                # If assessment has control gaps, add compliance gaps
                if assessment_score < assessment_max:
                    compliance_gaps[framework].extend([
                        f"{assessment_id}: {req}" for req in requirements
                    ])
        
        # Calculate overall score (0-100, higher is better)
        overall_score = round((total_weighted_score / max_possible_score * 100) if max_possible_score > 0 else 0, 1)
        
        # Determine risk rating (inverse of score)
        risk_rating = self._get_risk_rating(overall_score)
        
        return {
            'overall_score': overall_score,
            'risk_rating': risk_rating,
            'timestamp': datetime.now().isoformat(),
            'category_scores': category_scores,
            'control_gaps': control_gaps,
            'compliance_gaps': {k: list(set(v)) for k, v in compliance_gaps.items() if v},
            'summary': {
                'total_controls_assessed': max_possible_score,
                'controls_implemented': total_weighted_score,
                'critical_gaps': len([g for g in control_gaps if g['priority'] == 'CRITICAL']),
                'high_gaps': len([g for g in control_gaps if g['priority'] == 'HIGH']),
                'medium_gaps': len([g for g in control_gaps if g['priority'] == 'MEDIUM'])
            }
        }
    
    def _get_risk_rating(self, score: float) -> str:
        """Convert score to risk rating (inverse relationship)"""
        if score >= 80:
            return "LOW"
        elif score >= 60:
            return "MEDIUM"
        elif score >= 40:
            return "HIGH"
        else:
            return "CRITICAL"
    
    def generate_report(self, results: Dict, output_format: str = "text") -> str:
        """Generate human-readable report"""
        
        if output_format == "markdown":
            return self._generate_markdown_report(results)
        elif output_format == "json":
            import json
            return json.dumps(results, indent=2)
        else:
            return self._generate_text_report(results)
    
    def _generate_text_report(self, results: Dict) -> str:
        """Generate plain text report"""
        report = []
        report.append("="*70)
        report.append("GenAI Security Risk Assessment Report")
        report.append(f"Generated: {results['timestamp']}")
        report.append("="*70)
        report.append("")
        
        report.append(f"OVERALL RISK SCORE: {results['overall_score']}/100")
        report.append(f"RISK RATING: {results['risk_rating']}")
        report.append("")
        
        report.append("-"*70)
        report.append("CATEGORY BREAKDOWN")
        report.append("-"*70)
        for cat_id, cat_data in results['category_scores'].items():
            report.append(f"{cat_id} - {cat_data['name']}: {cat_data['score']}/100 [{cat_data['severity']}]")
        report.append("")
        
        report.append("-"*70)
        report.append("CONTROL GAPS")
        report.append("-"*70)
        summary = results['summary']
        report.append(f"Critical Gaps: {summary['critical_gaps']}")
        report.append(f"High Gaps: {summary['high_gaps']}")
        report.append(f"Medium Gaps: {summary['medium_gaps']}")
        report.append("")
        
        if results['control_gaps']:
            for i, gap in enumerate(results['control_gaps'][:10], 1):  # Top 10
                report.append(f"{i}. [{gap['priority']}] {gap['assessment']} - {gap['issue']}")
                report.append(f"   Status: {gap['status']}")
                if 'required_controls' in gap:
                    report.append(f"   Required Controls: {', '.join(gap['required_controls'])}")
                report.append("")
        
        report.append("-"*70)
        report.append("COMPLIANCE GAPS")
        report.append("-"*70)
        for framework, gaps in results['compliance_gaps'].items():
            report.append(f"{framework}: {len(gaps)} gaps")
            for gap in gaps[:5]:  # Show first 5
                report.append(f"  - {gap}")
            if len(gaps) > 5:
                report.append(f"  ... and {len(gaps)-5} more")
            report.append("")
        
        return "\n".join(report)
    
    def _generate_markdown_report(self, results: Dict) -> str:
        """Generate markdown report"""
        report = []
        report.append("# GenAI Security Risk Assessment Report")
        report.append(f"**Generated:** {results['timestamp']}")
        report.append("")
        
        report.append("## Executive Summary")
        report.append(f"- **Overall Risk Score:** {results['overall_score']}/100")
        report.append(f"- **Risk Rating:** `{results['risk_rating']}`")
        summary = results['summary']
        report.append(f"- **Critical Gaps:** {summary['critical_gaps']}")
        report.append(f"- **High Priority Gaps:** {summary['high_gaps']}")
        report.append("")
        
        report.append("## Category Scores")
        report.append("| Assessment | Score | Severity |")
        report.append("|-----------|-------|----------|")
        for cat_id, cat_data in results['category_scores'].items():
            report.append(f"| {cat_data['name']} | {cat_data['score']}/100 | {cat_data['severity']} |")
        report.append("")
        
        report.append("## Top Control Gaps")
        for i, gap in enumerate(results['control_gaps'][:10], 1):
            report.append(f"### {i}. {gap['issue']}")
            report.append(f"- **Priority:** {gap['priority']}")
            report.append(f"- **Status:** {gap['status']}")
            if 'required_controls' in gap:
                report.append(f"- **Required Controls:** {', '.join(gap['required_controls'])}")
            report.append("")
        
        return "\n".join(report)


def main():
    parser = argparse.ArgumentParser(description="GenAI Security Risk Scorer")
    parser.add_argument("--responses", "-r", required=True, help="Path to responses YAML file")
    parser.add_argument("--assessments", "-a", default="assessments", help="Path to assessments directory")
    parser.add_argument("--format", "-f", choices=["text", "markdown", "json"], default="text", help="Output format")
    parser.add_argument("--output", "-o", help="Output file (default: stdout)")
    
    args = parser.parse_args()
    
    # Load responses
    try:
        with open(args.responses, 'r', encoding='utf-8') as f:
            responses = yaml.safe_load(f)
    except Exception as e:
        print(f"Error loading responses: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Calculate risk score
    scorer = RiskScorer(assessments_dir=args.assessments)
    results = scorer.calculate_risk_score(responses)
    
    # Generate report
    report = scorer.generate_report(results, output_format=args.format)
    
    # Output
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(report)
        print(f"Report saved to: {args.output}")
    else:
        print(report)


if __name__ == "__main__":
    main()
