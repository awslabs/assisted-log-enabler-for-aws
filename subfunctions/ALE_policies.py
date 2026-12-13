# // Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# // SPDX-License-Identifier: Apache-2.0
# Assisted Log Enabler for AWS - Find resources that are not logging, and turn them on.
# Joshua "DozerCat" McKiddy - Customer Incident Response Team (CIRT) - AWS
"""S3 bucket policy builders shared by the single and multi account modes.

Every statement that lets an AWS service write into a log bucket carries aws:SourceAccount
(and aws:SourceArn where the service documents it) so another customer's resources cannot use
the service to write into the bucket (the confused deputy problem).
"""

import json

OWNER_ACL = {'s3:x-amz-acl': 'bucket-owner-full-control'}


def _as_list(accounts):
    return [accounts] if isinstance(accounts, str) else list(accounts)


def _bucket_arn(bucket_name):
    return 'arn:aws:s3:::' + bucket_name


def _source_conditions(accounts, arn_service=None, arn_resource='*', extra=None):
    """Build a Condition block: aws:SourceAccount, plus aws:SourceArn when the service documents it."""
    accounts = _as_list(accounts)
    equals = dict(extra or {})
    equals['aws:SourceAccount'] = accounts
    condition = {'StringEquals': equals}
    if arn_service:
        condition['ArnLike'] = {
            'aws:SourceArn': ['arn:aws:' + arn_service + ':*:' + account + ':' + arn_resource for account in accounts]
        }
    return condition


def log_bucket_policy(
    bucket_name, cloudtrail_account, log_source_accounts, guardduty_accounts, ale_roles=None, with_source_arn=False
):
    """Policy for the central log bucket (CloudTrail, VPC flow logs, Route 53 query logs, GuardDuty).

    cloudtrail_account: account that owns the trail writing under cloudtrail/AWSLogs/<account>/.
    log_source_accounts: accounts whose VPC flow logs / Route 53 query logs deliver here.
    guardduty_accounts: accounts whose GuardDuty detectors export findings here.
    ale_roles: ALE role ARNs allowed to read the bucket (multi account mode only).
    with_source_arn: also match aws:SourceArn on log delivery (single account mode).
    """
    bucket = _bucket_arn(bucket_name)
    # shortcut: multi account mode matches log delivery on aws:SourceAccount only. A per account
    # aws:SourceArn list would cut the number of accounts that fit in the 20 KB bucket policy limit.
    arn_service = 'logs' if with_source_arn else None
    delivery_condition = _source_conditions(log_source_accounts, arn_service, extra=OWNER_ACL)
    delivery_acl_condition = _source_conditions(log_source_accounts, arn_service)
    statements = [
        {
            'Sid': 'AWSCloudTrailAclCheck20150319',
            'Effect': 'Allow',
            'Principal': {'Service': 'cloudtrail.amazonaws.com'},
            'Action': 's3:GetBucketAcl',
            'Resource': bucket,
            'Condition': {'ArnLike': {'aws:SourceArn': 'arn:aws:cloudtrail:*:' + cloudtrail_account + ':trail/*'}},
        },
        {
            'Sid': 'AWSCloudTrailWrite20150319',
            'Effect': 'Allow',
            'Principal': {'Service': 'cloudtrail.amazonaws.com'},
            'Action': 's3:PutObject',
            'Resource': bucket + '/cloudtrail/AWSLogs/' + cloudtrail_account + '/*',
            'Condition': {
                'StringEquals': dict(OWNER_ACL),
                'ArnLike': {'aws:SourceArn': 'arn:aws:cloudtrail:*:' + cloudtrail_account + ':trail/*'},
            },
        },
        {
            'Sid': 'AWSLogDeliveryAclCheck',
            'Effect': 'Allow',
            'Principal': {'Service': 'delivery.logs.amazonaws.com'},
            'Action': 's3:GetBucketAcl',
            'Resource': bucket,
            'Condition': delivery_acl_condition,
        },
        {
            'Sid': 'AWSLogDeliveryWrite',
            'Effect': 'Allow',
            'Principal': {'Service': 'delivery.logs.amazonaws.com'},
            'Action': 's3:PutObject',
            'Resource': [bucket + '/vpcflowlogs/*', bucket + '/r53querylogs/*'],
            'Condition': delivery_condition,
        },
        {
            'Sid': 'Deny non-HTTPS access',
            'Effect': 'Deny',
            'Principal': '*',
            'Action': 's3:*',
            'Resource': bucket + '/guardduty/*',
            'Condition': {'Bool': {'aws:SecureTransport': 'false'}},
        },
        {
            'Sid': 'Allow GuardDuty Cross-Account S3 Permissions',
            'Effect': 'Allow',
            'Principal': {'Service': 'guardduty.amazonaws.com'},
            'Action': ['s3:PutObject', 's3:GetBucketLocation'],
            'Resource': [bucket, bucket + '/guardduty/*'],
            'Condition': _source_conditions(guardduty_accounts, 'guardduty' if with_source_arn else None, 'detector/*'),
        },
    ]
    if ale_roles:
        statements.append(
            {
                'Sid': 'Allow ALE Role to bucket',
                'Effect': 'Allow',
                'Principal': {'AWS': list(ale_roles)},
                'Action': ['s3:GetObject', 's3:ListBucket'],
                'Resource': [bucket, bucket + '/*'],
            }
        )
    return json.dumps({'Version': '2012-10-17', 'Statement': statements}, separators=(',', ':'))


def lb_log_bucket_policy(bucket_name, account_number, elb_account):
    """Policy for a per account load balancer access log bucket.

    The regional ELB log delivery account cannot carry aws:SourceAccount, so its write is limited to
    the AWSLogs/<account>/ key prefix of this account's own load balancers.
    """
    bucket = _bucket_arn(bucket_name)
    return json.dumps(
        {
            'Version': '2012-10-17',
            'Statement': [
                {
                    'Effect': 'Allow',
                    'Principal': {'Service': 'delivery.logs.amazonaws.com'},
                    'Action': 's3:GetBucketAcl',
                    'Resource': bucket,
                    'Condition': _source_conditions(account_number, 'logs'),
                },
                {
                    'Effect': 'Allow',
                    'Principal': {'Service': 'delivery.logs.amazonaws.com'},
                    'Action': 's3:PutObject',
                    'Resource': bucket + '/*',
                    'Condition': _source_conditions(account_number, 'logs', extra=OWNER_ACL),
                },
                {
                    'Effect': 'Allow',
                    'Principal': {'AWS': 'arn:aws:iam::' + elb_account + ':root'},
                    'Action': 's3:PutObject',
                    'Resource': bucket + '/*/AWSLogs/' + account_number + '/*',
                },
            ],
        }
    )


def waf_log_bucket_policy(bucket_name, organization_id, source_accounts):
    """Policy for the multi account WAFv2 log bucket: log delivery limited to the organization and its accounts."""
    bucket = _bucket_arn(bucket_name)
    org_condition = {'aws:ResourceOrgID': organization_id}
    return json.dumps(
        {
            'Version': '2012-10-17',
            'Id': 'AWSLogDeliveryWrite20150319',
            'Statement': [
                {
                    'Sid': 'AWSLogDeliveryWrite',
                    'Effect': 'Allow',
                    'Principal': {'Service': 'delivery.logs.amazonaws.com'},
                    'Action': 's3:PutObject',
                    'Resource': bucket + '/*',
                    'Condition': _source_conditions(source_accounts, extra=org_condition),
                },
                {
                    'Sid': 'AWSLogDeliveryAclCheck',
                    'Effect': 'Allow',
                    'Principal': {'Service': 'delivery.logs.amazonaws.com'},
                    'Action': 's3:GetBucketAcl',
                    'Resource': bucket,
                    'Condition': _source_conditions(source_accounts, extra=org_condition),
                },
            ],
        }
    )
