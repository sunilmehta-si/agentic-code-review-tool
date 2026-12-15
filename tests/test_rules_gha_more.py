"""GitHub Actions rules added in 0.12."""
import unittest

from agentic_code_review.rules.base import run_rules
from tests.helpers import ids

GHA = {"github-actions"}
WF = ".github/workflows/w.yml"


def found(src, rule_id):
    return [(f.line, f.severity.name, f.detail) for f in run_rules(WF, src, GHA) if f.rule_id == rule_id]


class GithubScriptInjection(unittest.TestCase):
    SRC = ("on: issues\njobs:\n  triage:\n    runs-on: ubuntu-latest\n    steps:\n"
           "      - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n"
           "        with:\n          script: |\n            const title = '${{ github.event.issue.title }}'\n"
           "            core.info(title)\n"
           "      - name: label\n        with:\n          script: console.log('${{ github.event.issue.body }}')\n"
           "        uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea # v7.0.1\n")

    def test_untrusted_data_in_a_github_script_is_reported_whatever_the_key_order(self):
        self.assertEqual(found(self.SRC, "ACR-GHA-002"),
                         [(9, "HIGH", "Interpolated into actions/github-script JavaScript."),
                          (13, "HIGH", "Interpolated into actions/github-script JavaScript.")])

    def test_payload_reads_and_script_inputs_of_other_actions_are_quiet(self):
        safe = self.SRC.replace("'${{ github.event.issue.title }}'", "context.payload.issue.title")
        self.assertEqual(found(safe, "ACR-GHA-002"), [(13, "HIGH", "Interpolated into actions/github-script JavaScript.")])
        other = ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                 "      - uses: some/action@60a0d83039c74a4aee543508d2ffcb1c3799cdea\n        with:\n"
                 "          script: echo '${{ github.event.issue.title }}'\n")
        self.assertNotIn("ACR-GHA-002", ids(WF, other, GHA))


class RunMappingsAreNotScripts(unittest.TestCase):
    def test_a_job_named_run_and_defaults_run_do_not_make_env_values_scripts(self):
        src = ("on:\n  issue_comment:\n    types: [created]\ndefaults:\n  run:\n    shell: bash\njobs:\n  run:\n"
               "    runs-on: ubuntu-latest\n    if: startsWith(github.event.comment.body, '/cvt')\n    steps:\n"
               "      - env:\n          BODY: ${{ github.event.comment.body }}\n        run: |\n"
               "          printf '%s' \"$BODY\"\n          echo ${{ github.event.comment.body }}\n")
        self.assertEqual([line for line, *_ in found(src, "ACR-GHA-002")], [16])

    def test_block_scalars_with_chomping_and_plain_multiline_scripts_still_count(self):
        for head in ("run: |+", "run: >-", "run: |2", "run:"):
            src = ("on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                   f"      - {head}\n          echo ${{{{ github.event.issue.title }}}}\n")
            self.assertEqual([line for line, *_ in found(src, "ACR-GHA-002")], [7], head)


class ActorBotCheck(unittest.TestCase):
    def wf(self, trigger, cond):
        return (f"on:\n  {trigger}:\n    types: [opened, synchronize]\njobs:\n  automerge:\n    runs-on: ubuntu-latest\n"
                f"    if: {cond}\n    steps:\n      - run: gh pr merge --auto --squash \"$PR\"\n")

    def test_actor_or_triggering_actor_compared_with_a_bot_in_a_privileged_workflow(self):
        for trigger in ("pull_request_target", "workflow_run"):
            for cond in ("github.actor == 'dependabot[bot]'", "${{ github.triggering_actor == \"renovate[bot]\" }}",
                         "'dependabot[bot]' == github.actor && true"):
                self.assertEqual([line for line, *_ in found(self.wf(trigger, cond), "ACR-GHA-019")], [7], (trigger, cond))

    def test_the_pull_request_author_or_an_unprivileged_trigger_is_quiet(self):
        self.assertEqual(found(self.wf("pull_request_target", "github.event.pull_request.user.login == 'dependabot[bot]'"),
                               "ACR-GHA-019"), [])
        self.assertEqual(found(self.wf("pull_request", "github.actor == 'dependabot[bot]'"), "ACR-GHA-019"), [])
        self.assertEqual(found(self.wf("pull_request_target", "github.actor != 'dependabot[bot]'"), "ACR-GHA-019"), [])
