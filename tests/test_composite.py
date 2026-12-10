"""Paired data-flow and filesystem-boundary regressions for local actions."""
from pathlib import Path
import json
import os
import tempfile
import unittest
from unittest.mock import patch

from wta.analyzer import analyze_sources, scan_repository
from wta.local_actions import action_directory
from wta.parser import InputError
from wta.report import apply_baseline, sarif_report
from test_analysis import PATH, PIN, workflow, rules

ACTION = '.github/actions/print/action.yml'


def action(code="echo '${{ inputs.title }}'", *, steps=None, inputs='  title:\n    description: Synthetic title\n'):
    return 'name: Fixture\ndescription: Synthetic action, never executed\ninputs:\n'+inputs+'runs:\n  using: composite\n  steps:\n'+(steps or '    - id: render\n      shell: bash\n      run: '+code+'\n')


def caller(value='${{ github.event.pull_request.title }}', extra='', event='pull_request'):
    return workflow('      - id: entry\n        uses: ./.github/actions/print\n        with:\n          title: '+value+'\n'+extra,event=event)


def report(main=None, child=None, more=None):
    return analyze_sources({PATH: main or caller(), ACTION: child or action(), **(more or {})})


def write_sources(root, files):
    for name, content in files.items():
        p=Path(root)/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_text(content)


class CompositeFlow(unittest.TestCase):
    def test_input_to_action_script_retains_two_files(self):
        r=report();self.assertFalse(r['incomplete'],r['errors'])
        self.assertEqual(rules(r),{'WTA001'})
        f=r['findings'][0]
        self.assertEqual(f['location'],{'path':ACTION,'line':11})
        self.assertEqual({x['path'] for x in f['trace']},{PATH,ACTION})
        self.assertTrue(any('inputs.title' in x['message'] for x in f['trace']))
        self.assertEqual(r['calls'][0]['kind'],'composite_action')
        self.assertEqual(len(f['context']),2)

    def test_corrected_shell_environment_has_no_finding(self):
        child=action(steps='    - shell: bash\n      env:\n        TITLE: ${{ inputs.title }}\n      run: printf \'%s\\n\' "$TITLE"\n')
        r=report(child=child);self.assertFalse(r['incomplete'],r['errors']);self.assertEqual(r['findings'],[])

    def test_environment_expression_reintroduces_candidate(self):
        child=action(steps='    - shell: bash\n      env:\n        TITLE: ${{ inputs.title }}\n      run: echo "${{ env.TITLE }}"\n')
        self.assertIn('WTA001',rules(report(child=child)))

    def test_literal_call_input_is_not_tainted(self):
        r=report(main=caller('fixed'));self.assertFalse(r['incomplete']);self.assertEqual(r['findings'],[])

    def test_literal_default_is_resolved(self):
        main=workflow('      - uses: ./.github/actions/print\n')
        r=report(main=main,child=action(inputs='  title:\n    default: fixed\n'))
        self.assertFalse(r['incomplete']);self.assertEqual(r['findings'],[])

    def test_missing_declared_input_is_empty_even_when_required(self):
        main=workflow('      - uses: ./.github/actions/print\n')
        r=report(main=main,child=action(inputs='  title:\n    required: true\n'))
        self.assertFalse(r['incomplete']);self.assertFalse(r['findings'])

    def test_expression_default_is_explicitly_unresolved(self):
        main=workflow('      - uses: ./.github/actions/print\n')
        r=report(main=main,child=action(inputs='  title:\n    default: ${{ github.event.issue.title }}\n'))
        self.assertTrue(r['incomplete']);self.assertIn('defaults',str(r['errors']))

    def test_explicit_input_overrides_unknown_default(self):
        r=report(main=caller('fixed'),child=action(inputs='  title:\n    default: ${{ github.event.issue.title }}\n'))
        self.assertFalse(r['incomplete']);self.assertFalse(r['findings'])

    def test_caller_environment_is_inherited(self):
        main=caller('fixed',extra='        env:\n          TITLE: ${{ github.event.issue.title }}\n')
        r=report(main=main,child=action('echo "${{ env.TITLE }}"'))
        self.assertFalse(r['incomplete']);self.assertIn('WTA001',rules(r))

    def test_action_step_environment_override_is_local(self):
        main=caller('fixed',extra='        env:\n          TITLE: ${{ github.event.issue.title }}\n')
        child=action(steps='    - id: fixed\n      shell: bash\n      env: {TITLE: fixed}\n      run: echo "${{ env.TITLE }}"\n    - id: inherited\n      shell: bash\n      run: echo "${{ env.TITLE }}"\n')
        r=report(main=main,child=child);self.assertEqual(len(r['findings']),1)
        self.assertEqual(r['findings'][0]['location']['line'],15)

    def test_nested_action_inputs_are_not_shared_implicitly(self):
        outer=action(steps='    - uses: ./nested\n')
        inner=action()
        r=report(child=outer,more={'nested/action.yml':inner})
        self.assertFalse(r['incomplete']);self.assertFalse(r['findings'])

    def test_nested_action_explicit_forwarding_has_three_file_trace(self):
        outer=action(steps='    - id: forward\n      uses: ./nested\n      with:\n        title: ${{ inputs.title }}\n')
        r=report(child=outer,more={'nested/action.yaml':action()})
        self.assertFalse(r['incomplete'],r['errors']);self.assertEqual(len(r['calls']),2)
        self.assertEqual({t['path'] for t in r['findings'][0]['trace']},{PATH,ACTION,'nested/action.yaml'})

    def test_nested_relative_path_is_repository_relative(self):
        outer=action(steps='    - uses: ./nested\n      with: {title: fixed}\n')
        r=report(child=outer,more={'nested/action.yml':action(),'.github/actions/print/nested/action.yml':'invalid'})
        self.assertFalse(r['incomplete'],r['errors'])
        self.assertNotIn('.github/actions/print/nested/action.yml',r['files_analyzed'])

    def test_reusable_workflow_to_composite_preserves_input(self):
        main='on: pull_request\npermissions: {contents: read}\njobs:\n  relay:\n    uses: ./.github/workflows/relay.yml\n    with:\n      title: ${{ github.event.pull_request.title }}\n'
        relay=caller('${{ inputs.title }}',event='workflow_call')
        r=report(main=main,more={'.github/workflows/relay.yml':relay})
        self.assertFalse(r['incomplete'],r['errors']);self.assertEqual(len(r['calls']),2)
        self.assertEqual(len(r['findings'][0]['context']),3)

    def test_repeated_calls_keep_distinct_contexts_and_taint(self):
        steps=''
        for identity,value in [('first','${{ github.event.issue.title }}'),('second','fixed'),('third','${{ github.event.issue.title }}')]:
            steps+=f'      - id: {identity}\n        uses: ./.github/actions/print\n        with:\n          title: {value}\n'
        r=report(main=workflow(steps));self.assertEqual(len(r['findings']),2)
        self.assertEqual(len({f['fingerprint'] for f in r['findings']}),2)

    def test_disabled_call_does_not_open_missing_action(self):
        main=workflow('      - if: false\n        uses: ./missing\n')
        r=analyze_sources({PATH:main});self.assertFalse(r['incomplete'])

    def test_unknown_call_condition_is_recorded_at_sink(self):
        r=report(main=caller().replace('        uses:',"        if: github.actor == 'maintainer'\n        uses:"))
        self.assertTrue(r['findings'][0]['capabilities']['conditions_present'])

    def test_conditional_inner_sink_is_recorded(self):
        child=action().replace('      shell:',"      if: github.actor == 'maintainer'\n      shell:")
        self.assertTrue(report(child=child)['findings'][0]['capabilities']['conditions_present'])

    def test_permission_ceiling_reaches_action(self):
        f=report()['findings'][0]
        self.assertEqual(f['capabilities']['declared_permissions'],{'contents':'read'})
        self.assertFalse(f['capabilities']['runtime_policy_verified'])

    def test_github_script_inside_composite(self):
        child=action(steps=f'    - uses: actions/github-script@{PIN}\n      with:\n        script: console.log("${{{{ inputs.title }}}}")\n')
        r=report(child=child);self.assertEqual(rules(r),{'WTA001'})

    def test_mutable_remote_dependency_inside_composite(self):
        r=report(child=action(steps='    - uses: example/action@main\n'))
        self.assertEqual(rules(r),{'WTA004'});self.assertEqual(r['findings'][0]['location']['path'],ACTION)

    def test_unsupported_output_provenance_in_call_is_incomplete(self):
        r=report(main=caller('${{ steps.prepare.outputs.title }}'))
        self.assertTrue(r['incomplete'])

    def test_unresolved_environment_does_not_silently_become_clean(self):
        main=caller('${{ env.TITLE }}',extra='        env:\n          TITLE: ${{ steps.prepare.outputs.title }}\n')
        r=report(main=main);self.assertTrue(r['incomplete'])

    def test_cycle_is_bounded(self):
        r=report(child=action(steps='    - uses: ./.github/actions/print\n'))
        self.assertTrue(r['incomplete']);self.assertIn('cycle',str(r['errors']))

    def test_depth_limit_is_bounded(self):
        files={PATH:workflow('      - uses: ./a0\n')}
        for i in range(10): files[f'a{i}/action.yml']=action(steps=f'    - uses: ./a{i+1}\n')
        r=analyze_sources(files);self.assertTrue(r['incomplete']);self.assertIn('depth limit',str(r['errors']))

    def test_combined_context_limit(self):
        with patch('wta.analyzer.MAX_CONTEXTS',1):
            self.assertTrue(report()['incomplete'])

    def test_missing_and_ambiguous_metadata(self):
        self.assertTrue(analyze_sources({PATH:caller()})['incomplete'])
        self.assertTrue(report(more={'.github/actions/print/action.yaml':action()})['incomplete'])

    def test_native_action_is_visible_coverage_gap(self):
        child='name: native\nruns: {using: node24, main: index.js}\n'
        r=report(child=child);self.assertTrue(r['incomplete']);self.assertIn('JavaScript/Docker',str(r['errors']))

    def test_self_repository_reference_is_not_mislabeled_remote(self):
        r=analyze_sources({PATH:workflow('      - uses: $/.github/actions/print\n')})
        self.assertTrue(r['incomplete']);self.assertNotIn('WTA004',rules(r))

    def test_alias_and_invalid_action_shapes_are_rejected(self):
        for child in ['runs: {using: composite, steps: []}',action().replace('      shell: bash\n',''),action().replace('title:\n    description: Synthetic title','title: wrong'),action(steps='    - &a {run: echo ok, shell: bash}\n    - *a\n')]:
            with self.subTest(child=child): self.assertTrue(report(child=child)['incomplete'])

    def test_baseline_id_survives_comment_insertions(self):
        before=report();after=report(child='# comment\n'+action())
        apply_baseline(after,before)
        self.assertEqual(after['findings'][0]['baseline_state'],'unchanged')
        self.assertEqual(after['resolved'],[])

    def test_sarif_contains_action_location_and_multifile_trace(self):
        s=sarif_report(report())['runs'][0]['results'][0]
        self.assertEqual(s['locations'][0]['physicalLocation']['artifactLocation']['uri'],ACTION)
        self.assertGreaterEqual(len(s['codeFlows'][0]['threadFlows'][0]['locations']),3)


class CompositeOrdering(unittest.TestCase):
    def test_checkout_in_action_precedes_parent_execution(self):
        child=action(steps=f'    - uses: actions/checkout@{PIN}\n      with:\n        ref: ${{{{ github.event.pull_request.head.sha }}}}\n')
        main=caller(event='pull_request_target')+'      - id: after\n        run: python build.py\n'
        r=report(main=main,child=child);self.assertIn('WTA002',rules(r))

    def test_future_checkout_does_not_taint_earlier_action_execution(self):
        child=action(steps=f'    - shell: bash\n      run: python build.py\n    - uses: actions/checkout@{PIN}\n      with:\n        ref: ${{{{ github.event.pull_request.head.sha }}}}\n')
        self.assertNotIn('WTA002',rules(report(main=caller(event='pull_request_target'),child=child)))

    def test_parent_checkout_precedes_nested_action_execution(self):
        main=caller(event='pull_request_target').replace('      - id: entry',f'      - uses: actions/checkout@{PIN}\n        with:\n          ref: ${{{{ github.event.pull_request.head.sha }}}}\n      - id: entry')
        r=report(main=main,child=action('python build.py'))
        self.assertTrue(any(f['rule_id']=='WTA002' and f['location']['path']==ACTION for f in r['findings']))

    def test_artifact_order_crosses_action_boundary(self):
        child=action(steps=f'    - uses: actions/download-artifact@{PIN}\n')
        main=caller(event='workflow_run')+'      - run: python build.py\n'
        self.assertIn('WTA006',rules(report(main=main,child=child)))

    def test_other_jobs_do_not_inherit_checkout_state(self):
        child=action(steps=f'    - uses: actions/checkout@{PIN}\n      with:\n        ref: ${{{{ github.event.pull_request.head.sha }}}}\n')
        main=caller(event='pull_request_target')+'  separate:\n    runs-on: ubuntu-latest\n    steps:\n      - run: python build.py\n'
        self.assertNotIn('WTA002',rules(report(main=main,child=child)))


class LocalActionInputs(unittest.TestCase):
    def test_traversal_absolute_dynamic_and_windows_paths(self):
        for value in ['./../outside','./a/../../outside','.//etc','./C:/tmp','./a\\b','./${{ inputs.path }}']:
            with self.subTest(path=value), self.assertRaises(InputError): action_directory(value)

    def test_only_referenced_metadata_is_loaded(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller(),ACTION:action(),'unused/action.yml':'malformed: ['})
            r=scan_repository(tmp);self.assertFalse(r['incomplete'],r['errors'])
            self.assertEqual(set(r['files_analyzed']),{PATH,ACTION})

    def test_yaml_extension_and_repository_root_action(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller().replace('./.github/actions/print','./'),'action.yaml':action()})
            r=scan_repository(tmp);self.assertFalse(r['incomplete'],r['errors']);self.assertIn('WTA001',rules(r))

    def test_symlinked_action_file_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller(),'source.yml':action()})
            target=Path(tmp)/ACTION;target.parent.mkdir(parents=True);target.symlink_to(Path(tmp)/'source.yml')
            self.assertTrue(scan_repository(tmp)['incomplete'])

    def test_symlinked_parent_directory_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryDirectory() as outside:
            write_sources(tmp,{PATH:caller()});write_sources(outside,{'print/action.yml':action()})
            (Path(tmp)/'.github/actions').symlink_to(outside,target_is_directory=True)
            r=scan_repository(tmp);self.assertTrue(r['incomplete']);self.assertNotIn(ACTION,r['files_analyzed'])

    @unittest.skipUnless(hasattr(os,'mkfifo'),'POSIX FIFO')
    def test_action_fifo_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller()});p=Path(tmp)/ACTION;p.parent.mkdir(parents=True);os.mkfifo(p)
            self.assertTrue(scan_repository(tmp)['incomplete'])

    def test_malformed_utf8_and_oversize_inputs(self):
        for data in [b'\xff',b'x'*262145]:
            with self.subTest(size=len(data)), tempfile.TemporaryDirectory() as tmp:
                write_sources(tmp,{PATH:caller()});p=Path(tmp)/ACTION;p.parent.mkdir(parents=True);p.write_bytes(data)
                self.assertTrue(scan_repository(tmp)['incomplete'])

    def test_combined_file_budget_counts_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller(),ACTION:action()})
            with patch('wta.local_actions.MAX_FILES',1): self.assertTrue(scan_repository(tmp)['incomplete'])

    def test_combined_byte_budget_counts_actions(self):
        with tempfile.TemporaryDirectory() as tmp:
            write_sources(tmp,{PATH:caller(),ACTION:action()})
            with patch('wta.local_actions.MAX_TOTAL_BYTES',len(caller().encode())): self.assertTrue(scan_repository(tmp)['incomplete'])

    def test_action_scripts_are_never_executed(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker=Path(tmp)/'never-created'
            write_sources(tmp,{PATH:caller(),ACTION:action('touch '+str(marker))})
            scan_repository(tmp);self.assertFalse(marker.exists())

    def test_raw_script_and_input_values_are_not_reported(self):
        private='synthetic-private-value-123'
        r=report(main=caller(private),child=action('echo '+private))
        self.assertNotIn(private,json.dumps(r))
