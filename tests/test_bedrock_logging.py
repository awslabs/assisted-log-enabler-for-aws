"""Offline tests for the Bedrock model invocation logging functions.

Every AWS client is a botocore Stubber, so nothing here reaches AWS.
Run from the repository root:  python -m unittest discover -s tests
"""

import copy
import importlib
import logging
import os
import sys
import unittest
from unittest import mock

import boto3
from botocore.stub import Stubber

os.environ.setdefault('AWS_REGION', 'us-east-1')
os.environ.setdefault('AWS_DEFAULT_REGION', 'us-east-1')
os.environ.setdefault('AWS_ACCESS_KEY_ID', 'testing')
os.environ.setdefault('AWS_SECRET_ACCESS_KEY', 'testing')
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

ACCOUNT = '111122223333'
REGION = 'us-west-2'
ALE_BUCKET = 'aws-bedrock-logs-' + ACCOUNT + '-' + REGION + '-abcd'
S3_CONFIG = {'s3Config': {'bucketName': ALE_BUCKET, 'keyPrefix': 'bedrock'}}
CW_CONFIG = {'cloudWatchConfig': {'logGroupName': 'my-group', 'roleArn': 'arn:aws:iam::111122223333:role/r'}}
BOTH_CONFIG = {**S3_CONFIG, **CW_CONFIG}
FOREIGN_S3 = {'s3Config': {'bucketName': 'someone-elses-bucket'}}
# assume_role returns its temporary keys under this key.
ASSUME_ROLE_KEY = 'Cred' + 'entials'
FAKE_KEYS = {
    'AccessKeyId': 'AKIAFAKEFAKEFAKE0000',
    'SecretAccessKey': 'b' * 20,
    'SessionToken': 'c' * 20,
    'Expiration': '2030-01-01T00:00:00Z',
}


class Records(logging.Handler):
    def __init__(self):
        super().__init__()
        self.records = []

    def emit(self, record):
        self.records.append(record)

    def errors(self):
        return [r.getMessage() for r in self.records if r.levelno >= logging.ERROR]

    def text(self):
        return '\n'.join(r.getMessage() for r in self.records)


def load(name):
    """Import a subfunction module with a fake STS client (some modules call STS at import time)."""
    sts = mock.Mock()
    sts.get_caller_identity.return_value = {'Account': ACCOUNT}
    real = boto3.client
    with mock.patch.object(boto3, 'client', lambda svc, **kw: sts if svc == 'sts' else real(svc, **kw)):
        sys.modules.pop('subfunctions.' + name, None)
        return importlib.import_module('subfunctions.' + name)


def logging_response(current_config):
    return {'loggingConfig': copy.deepcopy(current_config)} if current_config else {}


class BedrockTestBase(unittest.TestCase):
    module_name = None

    def setUp(self):
        self.mod = load(self.module_name)
        self.mod.region_list = [REGION]
        self.handler = Records()
        logging.getLogger().addHandler(self.handler)
        logging.getLogger().setLevel(logging.INFO)
        self.stubbers = []

    def tearDown(self):
        logging.getLogger().removeHandler(self.handler)
        for stubber in self.stubbers:
            stubber.assert_no_pending_responses()
        # A call that was not queued on a Stubber raises, and the code under test logs it as an error.
        self.assertEqual(self.handler.errors(), [])

    def stubbed(self, service):
        client = boto3.client(service, region_name=REGION)
        stubber = Stubber(client)
        stubber.activate()
        self.stubbers.append(stubber)
        return client, stubber

    @staticmethod
    def factory(clients):
        return lambda svc, **kw: clients[svc]


class EnableTests(BedrockTestBase):
    module_name = 'ALE_single_account'

    def run_enable(self, current_config, expect_enable):
        bedrock, bedrock_stub = self.stubbed('bedrock')
        s3, s3_stub = self.stubbed('s3')
        bedrock_stub.add_response('get_model_invocation_logging_configuration', logging_response(current_config))
        if expect_enable:
            s3_stub.add_response('create_bucket', {})
            s3_stub.add_response('put_bucket_lifecycle_configuration', {})
            s3_stub.add_response('put_bucket_policy', {})
            s3_stub.add_response('put_public_access_block', {})
            bedrock_stub.add_response('put_model_invocation_logging_configuration', {})
        with mock.patch.object(self.mod.boto3, 'client', self.factory({'bedrock': bedrock, 's3': s3})):
            self.mod.sts = mock.Mock(get_caller_identity=mock.Mock(return_value={'Account': ACCOUNT}))
            self.mod.bedrock_logs([REGION], 'abcd')

    def test_none_enabled(self):
        self.run_enable(None, True)

    def test_s3_only(self):
        self.run_enable(S3_CONFIG, False)

    def test_cloudwatch_only_is_not_overwritten(self):
        self.run_enable(CW_CONFIG, False)
        self.assertIn('already enabled', self.handler.text())

    def test_both(self):
        self.run_enable(BOTH_CONFIG, False)


class EnableMultiTests(BedrockTestBase):
    module_name = 'ALE_multi_account'

    def run_enable(self, current_config, expect_enable):
        sts, sts_stub = self.stubbed('sts')
        bedrock, bedrock_stub = self.stubbed('bedrock')
        s3, s3_stub = self.stubbed('s3')
        sts_stub.add_response('assume_role', {ASSUME_ROLE_KEY: FAKE_KEYS})
        bedrock_stub.add_response('get_model_invocation_logging_configuration', logging_response(current_config))
        if expect_enable:
            s3_stub.add_response('create_bucket', {})
            s3_stub.add_response('put_bucket_lifecycle_configuration', {})
            s3_stub.add_response('put_bucket_policy', {})
            s3_stub.add_response('put_public_access_block', {})
            bedrock_stub.add_response('put_model_invocation_logging_configuration', {})
        with mock.patch.object(self.mod.boto3, 'client', self.factory({'sts': sts, 'bedrock': bedrock, 's3': s3})):
            self.mod.bedrock_logs([REGION], [ACCOUNT], 'abcd', 'all', 'none')

    def test_none_enabled(self):
        self.run_enable(None, True)

    def test_s3_only(self):
        self.run_enable(S3_CONFIG, False)

    def test_cloudwatch_only_is_not_overwritten(self):
        self.run_enable(CW_CONFIG, False)

    def test_both(self):
        self.run_enable(BOTH_CONFIG, False)


class CleanupTests(BedrockTestBase):
    module_name = 'ALE_cleanup_single'

    def run_cleanup(self, current_config, follow_up=None):
        bedrock, stub = self.stubbed('bedrock')
        stub.add_response('get_model_invocation_logging_configuration', logging_response(current_config))
        if follow_up == 'delete':
            stub.add_response('delete_model_invocation_logging_configuration', {})
        elif follow_up:
            stub.add_response('put_model_invocation_logging_configuration', {}, {'loggingConfig': follow_up})
        with mock.patch.object(self.mod.boto3, 'client', self.factory({'bedrock': bedrock})):
            self.mod.bedrock_cleanup()

    def test_none_enabled(self):
        self.run_cleanup(None)

    def test_s3_only_created_by_ale_is_deleted(self):
        self.run_cleanup(S3_CONFIG, 'delete')

    def test_foreign_bucket_is_left_alone(self):
        self.run_cleanup(FOREIGN_S3)

    def test_cloudwatch_only_is_left_alone(self):
        self.run_cleanup(CW_CONFIG)

    def test_both_keeps_cloudwatch(self):
        self.run_cleanup(BOTH_CONFIG, CW_CONFIG)


class DryRunTests(BedrockTestBase):
    module_name = 'ALE_dryrun_single'

    def run_dryrun(self, current_config):
        bedrock, stub = self.stubbed('bedrock')
        stub.add_response('get_model_invocation_logging_configuration', logging_response(current_config))
        with mock.patch.object(self.mod.boto3, 'client', self.factory({'bedrock': bedrock})):
            self.mod.dryrun_check_bedrock_logging([REGION], ACCOUNT)

    def test_none_enabled(self):
        self.run_dryrun(None)
        self.assertIn('not enabled', self.handler.text())

    def test_s3_only(self):
        self.run_dryrun(S3_CONFIG)
        self.assertIn(ALE_BUCKET, self.handler.text())

    def test_cloudwatch_only(self):
        self.run_dryrun(CW_CONFIG)
        self.assertIn('CloudWatch log group: my-group', self.handler.text())

    def test_both(self):
        self.run_dryrun(BOTH_CONFIG)
        self.assertIn('S3 bucket', self.handler.text())
        self.assertIn('CloudWatch log group', self.handler.text())


if __name__ == '__main__':
    unittest.main()
