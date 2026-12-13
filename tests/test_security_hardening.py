"""Offline tests for the issue #69 security hardening.

Checks the S3 bucket policies the tool writes (through botocore Stubbers, so nothing reaches AWS), the
example IAM policies, the child account CloudFormation template and the pinned GitHub Action.
Run from the repository root:  python -m unittest discover -s tests
"""

import json
import os
import re
import unittest

import boto3
from botocore.stub import Stubber
from test_bedrock_logging import ACCOUNT, REGION, Records, load  # also sets the fake AWS environment

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BUCKET = 'aws-log-collection-' + ACCOUNT + '-' + REGION + '-abcdef'
ORG_ACCOUNTS = [ACCOUNT, '444455556666']


class PolicyMatches:
    """Stubber parameter that accepts a Policy string when the check passes, so the test sees the real argument."""

    def __init__(self, check):
        self.check = check
        self.policy = None

    def __eq__(self, other):
        self.policy = json.loads(other)
        self.check(self.policy)
        return True

    def __repr__(self):
        return '<PolicyMatches>'


def service_statements(policy):
    for statement in policy['Statement']:
        principal = statement.get('Principal')
        if statement['Effect'] == 'Allow' and isinstance(principal, dict) and 'Service' in principal:
            yield statement


def condition_keys(statement):
    return {key for operator in statement.get('Condition', {}).values() for key in operator}


class BucketPolicyAssertions(unittest.TestCase):
    def assert_service_statements_scoped(self, policy):
        """Every Allow for a log service has aws:SourceAccount or aws:SourceArn."""
        seen = 0
        for statement in service_statements(policy):
            seen += 1
            keys = condition_keys(statement)
            self.assertTrue(
                keys & {'aws:SourceAccount', 'aws:SourceArn'},
                'no source condition on ' + str(statement.get('Sid')) + ': ' + json.dumps(statement),
            )
        self.assertGreater(seen, 0)

    def stub_put_bucket_policy(self, module, check):
        client = boto3.client('s3', region_name=REGION)
        stubber = Stubber(client)
        stubber.activate()
        matcher = PolicyMatches(check)
        stubber.add_response('put_bucket_policy', {}, {'Bucket': BUCKET, 'Policy': matcher})
        self.addCleanup(stubber.assert_no_pending_responses)
        module.s3 = client
        return matcher


class SingleAccountBucketPolicyTests(BucketPolicyAssertions):
    def setUp(self):
        self.mod = load('ALE_single_account')

    def check(self, policy):
        self.assert_service_statements_scoped(policy)
        by_sid = {s['Sid']: s for s in policy['Statement']}
        delivery = by_sid['AWSLogDeliveryWrite']['Condition']
        self.assertEqual(delivery['StringEquals']['aws:SourceAccount'], [ACCOUNT])
        self.assertEqual(delivery['ArnLike']['aws:SourceArn'], ['arn:aws:logs:*:' + ACCOUNT + ':*'])
        self.assertEqual(
            by_sid['AWSCloudTrailWrite20150319']['Condition']['ArnLike']['aws:SourceArn'],
            'arn:aws:cloudtrail:*:' + ACCOUNT + ':trail/*',
        )
        guardduty = by_sid['Allow GuardDuty Cross-Account S3 Permissions']
        self.assertEqual(guardduty['Condition']['StringEquals']['aws:SourceAccount'], [ACCOUNT])
        self.assertEqual(by_sid['Deny non-HTTPS access']['Principal'], '*')

    def test_custom_bucket_policy_is_scoped(self):
        matcher = self.stub_put_bucket_policy(self.mod, self.check)
        self.mod.update_custom_bucket_policy(BUCKET, ACCOUNT)
        self.assertIsNotNone(matcher.policy)

    def test_lb_bucket_policy_is_scoped(self):
        policy = json.loads(
            self.mod.ALE_policies.lb_log_bucket_policy('aws-lb-log-collection-x', ACCOUNT, '127311923021')
        )
        elb = [s for s in policy['Statement'] if 'AWS' in s['Principal']][0]
        self.assertEqual(elb['Resource'], 'arn:aws:s3:::aws-lb-log-collection-x/*/AWSLogs/' + ACCOUNT + '/*')
        self.assert_service_statements_scoped(policy)


class MultiAccountBucketPolicyTests(BucketPolicyAssertions):
    def setUp(self):
        self.mod = load('ALE_multi_account')

    def test_custom_bucket_policy_is_scoped(self):
        def check(policy):
            self.assert_service_statements_scoped(policy)
            by_sid = {s['Sid']: s for s in policy['Statement']}
            for sid in ('AWSLogDeliveryWrite', 'AWSLogDeliveryAclCheck'):
                self.assertEqual(by_sid[sid]['Condition']['StringEquals']['aws:SourceAccount'], ORG_ACCOUNTS)
            self.assertEqual(
                by_sid['AWSCloudTrailAclCheck20150319']['Condition']['ArnLike']['aws:SourceArn'],
                'arn:aws:cloudtrail:*:' + ACCOUNT + ':trail/*',
            )
            roles = by_sid['Allow ALE Role to bucket']['Principal']['AWS']
            self.assertEqual(roles, ['arn:aws:iam::' + a + ':role/Assisted_Log_Enabler_IAM_Role' for a in ORG_ACCOUNTS])

        matcher = self.stub_put_bucket_policy(self.mod, check)
        self.mod.update_custom_bucket_policy(BUCKET, ACCOUNT, ORG_ACCOUNTS)
        self.assertIsNotNone(matcher.policy)

    def test_lb_and_waf_policies_are_scoped(self):
        policies = self.mod.ALE_policies
        lb = json.loads(policies.lb_log_bucket_policy('aws-lb-log-collection-x', ACCOUNT, '127311923021'))
        self.assert_service_statements_scoped(lb)
        waf = json.loads(policies.waf_log_bucket_policy('aws-waf-logs-ale-x', 'o-abcdefg123', ORG_ACCOUNTS))
        self.assert_service_statements_scoped(waf)
        for statement in waf['Statement']:
            self.assertEqual(statement['Condition']['StringEquals']['aws:ResourceOrgID'], 'o-abcdefg123')

    def test_policy_stays_under_the_20kb_bucket_policy_limit_for_150_accounts(self):
        accounts = [str(100000000000 + n) for n in range(150)]
        roles = ['arn:aws:iam::' + a + ':role/Assisted_Log_Enabler_IAM_Role' for a in accounts]
        policy = self.mod.ALE_policies.log_bucket_policy(BUCKET, ACCOUNT, accounts, accounts, ale_roles=roles)
        self.assertLess(len(policy), 20 * 1024)


def load_permission_file(name):
    with open(os.path.join(ROOT, 'permissions', name)) as handle:
        return json.loads(''.join(line for line in handle if not line.lstrip().startswith('//')))


class ExampleIamPolicyTests(unittest.TestCase):
    NAMES = [n for n in sorted(os.listdir(os.path.join(ROOT, 'permissions'))) if n.endswith('.json')]
    # Actions with no resource-level permissions, or List/Describe/Get calls, may keep Resource "*".
    READ_ONLY = re.compile(r'^[a-z0-9-]+:(Describe|List|Get)')
    NO_RESOURCE_TYPE = {
        'logs:CreateLogDelivery',
        'bedrock:PutModelInvocationLoggingConfiguration',
        'bedrock:DeleteModelInvocationLoggingConfiguration',
    }

    def test_files_are_valid_json(self):
        self.assertTrue(self.NAMES)
        for name in self.NAMES:
            load_permission_file(name)

    def test_wildcard_resource_only_for_actions_without_resource_level_permissions(self):
        for name in self.NAMES:
            for statement in load_permission_file(name)['Statement']:
                if statement['Resource'] != '*':
                    continue
                for action in statement['Action']:
                    self.assertTrue(
                        self.READ_ONLY.match(action) or action in self.NO_RESOURCE_TYPE,
                        name + ' grants ' + action + ' on every resource',
                    )

    def test_log_buckets_are_scoped_by_name(self):
        for name in ('ALE_permissions_example_single_account.json', 'ALE_permissions_example_multi_account.json'):
            statements = {s['Sid']: s for s in load_permission_file(name)['Statement']}
            resources = statements['ManageAssistedLogEnablerBuckets']['Resource']
            self.assertTrue(all(r.startswith('arn:aws:s3:::aws-') for r in resources))


class ChildAccountTemplateTests(unittest.TestCase):
    """The template uses CloudFormation tags, so these checks read the text instead of parsing it."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, 'permissions', 'ALE_child_account_role.yaml')) as handle:
            cls.text = handle.read()

    def test_trust_policy_requires_org_and_source_role(self):
        trust = self.text[self.text.index('AssumeRolePolicyDocument:') :]
        self.assertIn("'aws:PrincipalOrgID': !Ref OrgId", trust)
        self.assertIn("'aws:PrincipalArn': !Ref SourceRoleArn", trust)

    def test_source_role_parameter_is_required(self):
        block = self.text[self.text.index('  SourceRoleArn:') : self.text.index('  OrgId:')]
        self.assertNotIn('Default:', block)

    def test_no_bare_wildcard_resource_outside_the_documented_statement(self):
        for statement in re.split(r'\n          - ', self.text):
            if "Resource: '*'" in statement:
                self.assertIn('NoResourceLevelPermissions', statement)


class WorkflowPinTests(unittest.TestCase):
    def test_third_party_actions_are_pinned_to_a_commit_sha(self):
        workflows = os.path.join(ROOT, '.github', 'workflows')
        for name in os.listdir(workflows):
            with open(os.path.join(workflows, name)) as handle:
                for line in handle:
                    match = re.search(r'uses:\s*(\S+)@(\S+)', line)
                    if match and not match.group(1).startswith('actions/'):
                        self.assertRegex(match.group(2), r'^[0-9a-f]{40}$', name + ': ' + line.strip())


if __name__ == '__main__':
    unittest.main()
