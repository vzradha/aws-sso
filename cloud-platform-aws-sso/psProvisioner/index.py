import json
import logging
import time
import urllib.request
import boto3
import os
import yaml

logger = logging.getLogger()
logger.setLevel(logging.INFO)

sso_admin_client = boto3.client('sso-admin')
ps_arn_cache = {}

def get_permission_set_arn_by_name(instance_arn, name):
    if name in ps_arn_cache: return ps_arn_cache[name]
    paginator = sso_admin_client.get_paginator('list_permission_sets')
    for page in paginator.paginate(InstanceArn=instance_arn):
        for ps_arn in page.get('PermissionSets', []):
            ps_details = sso_admin_client.describe_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn)
            if ps_details.get('PermissionSet', {}).get('Name') == name:
                ps_arn_cache[name] = ps_arn
                return ps_arn
    return None # Return None if not found

def get_defs_from_props(props):
    """Parses YAML and returns a dictionary of permission set definitions, keyed by name."""
    defs = {}
    config_str = props.get('ConfigurationYaml', '{}')
    config = yaml.safe_load(config_str)
    
    ps_defs = config.get('identityCenter', {}).get('identityCenterPermissionSets', [])
    if not ps_defs:
        logger.warning("No identityCenterPermissionSets found in the configuration.")
        return defs
        
    for ps_def in ps_defs:
        name = ps_def['name']
        defs[name] = {
            'sessionDuration': f"PT{ps_def.get('sessionDuration', 120)}M", # Default to 2 hours
            'managedPolicies': ps_def.get('policies', {}).get('awsManaged', [])
        }
    return defs

def handler(event, context):
    logger.info("Received event: %s", json.dumps(event))
    try:
        request_type = event['RequestType']
        event['PhysicalResourceId'] = f"{event['StackId']}-{event['LogicalResourceId']}"
        if request_type == 'Create': handle_create(event)
        elif request_type == 'Update': handle_update(event)
        elif request_type == 'Delete': handle_delete(event)
        send_response(event, 'SUCCESS')
    except Exception as e:
        logger.error(f"Handler failed: {e}", exc_info=True)
        send_response(event, 'FAILED', reason=str(e))

def handle_create(event):
    logger.info("Handling Create request.")
    props = event['ResourceProperties']
    instance_arn = props['IdentityCenterInstanceArn']
    desired_defs = get_defs_from_props(props)
    for name, definition in desired_defs.items():
        logger.info(f"Creating Permission Set: {name}")
        ps_arn = get_permission_set_arn_by_name(instance_arn, name)
        if not ps_arn:
            response = sso_admin_client.create_permission_set(
                InstanceArn=instance_arn, Name=name, SessionDuration=definition['sessionDuration']
            )
            ps_arn = response['PermissionSet']['PermissionSetArn']
            logger.info(f"Created Permission Set '{name}' with ARN: {ps_arn}")
        else:
            logger.warning(f"Permission Set '{name}' already exists with ARN {ps_arn}. Updating it instead.")
            sso_admin_client.update_permission_set(
                InstanceArn=instance_arn, PermissionSetArn=ps_arn, SessionDuration=definition['sessionDuration']
            )
        
        # Attach policies
        for policy_arn in definition['managedPolicies']:
            logger.info(f"Attaching policy {policy_arn} to {name}")
            sso_admin_client.attach_managed_policy_to_permission_set(
                InstanceArn=instance_arn, PermissionSetArn=ps_arn, ManagedPolicyArn=policy_arn
            )

def handle_delete(event):
    logger.info("Handling Delete request.")
    props = event['ResourceProperties']
    instance_arn = props['IdentityCenterInstanceArn']
    defs_to_delete = get_defs_from_props(props)
    for name in defs_to_delete.keys():
        ps_arn = get_permission_set_arn_by_name(instance_arn, name)
        if ps_arn:
            logger.info(f"Deleting Permission Set: {name} ({ps_arn})")
            sso_admin_client.delete_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn)
        else:
            logger.warning(f"Could not find Permission Set '{name}' to delete. It may have been deleted manually.")
            
def handle_update(event):
    logger.info("Handling Update request.")
    instance_arn = event['ResourceProperties']['IdentityCenterInstanceArn']
    old_defs = get_defs_from_props(event['OldResourceProperties'])
    new_defs = get_defs_from_props(event['ResourceProperties'])

    old_names, new_names = set(old_defs.keys()), set(new_defs.keys())
    to_create = new_names - old_names
    to_delete = old_names - new_names
    to_check = new_names.intersection(old_names)

    # Create new permission sets
    for name in to_create:
        handle_create({'ResourceProperties': {'IdentityCenterInstanceArn': instance_arn, 'ConfigurationYaml': yaml.dump({'identityCenter': {'identityCenterPermissionSets': [{'name': name, **new_defs[name]}]}})}})

    # Delete old permission sets
    for name in to_delete:
        handle_delete({'ResourceProperties': {'IdentityCenterInstanceArn': instance_arn, 'ConfigurationYaml': yaml.dump({'identityCenter': {'identityCenterPermissionSets': [{'name': name, **old_defs[name]}]}})}})
    
    # Update existing permission sets
    for name in to_check:
        ps_arn = get_permission_set_arn_by_name(instance_arn, name)
        if not ps_arn:
            logger.error(f"Cannot update '{name}' as it was not found.")
            continue
        
        old_def, new_def = old_defs[name], new_defs[name]
        # Update session duration
        if old_def['sessionDuration'] != new_def['sessionDuration']:
            logger.info(f"Updating session duration for {name} to {new_def['sessionDuration']}")
            sso_admin_client.update_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn, SessionDuration=new_def['sessionDuration'])
        
        # Update policies
        old_policies, new_policies = set(old_def['managedPolicies']), set(new_def['managedPolicies'])
        policies_to_add = new_policies - old_policies
        policies_to_remove = old_policies - new_policies

        for policy_arn in policies_to_add:
            logger.info(f"Attaching policy {policy_arn} to {name}")
            sso_admin_client.attach_managed_policy_to_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn, ManagedPolicyArn=policy_arn)
        
        for policy_arn in policies_to_remove:
            logger.info(f"Detaching policy {policy_arn} from {name}")
            sso_admin_client.detach_managed_policy_from_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_arn, ManagedPolicyArn=policy_arn)

def send_response(event, status, reason=None):
    response_body = json.dumps({
        'Status': status,
        'Reason': reason or f"See CloudWatch logs for details: {os.environ.get('AWS_LAMBDA_LOG_STREAM_NAME')}",
        'PhysicalResourceId': event['PhysicalResourceId'],
        'StackId': event['StackId'],
        'RequestId': event['RequestId'],
        'LogicalResourceId': event['LogicalResourceId'],
    }).encode('utf-8')
    headers = {'Content-Type': '', 'Content-Length': str(len(response_body))}
    req = urllib.request.Request(event['ResponseURL'], data=response_body, method='PUT', headers=headers)
    try:
        with urllib.request.urlopen(req) as resp:
            logger.info(f"CFN response status code: {resp.getcode()}")
    except Exception as e:
        logger.error(f"Failed to send CFN response: {e}")
