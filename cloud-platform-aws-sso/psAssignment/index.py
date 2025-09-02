import json
import logging
import time
import urllib.request
import boto3
import os
import yaml

# Configure logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

sso_admin_client = boto3.client('sso-admin')
identity_store_client = boto3.client('identitystore')

# Caches
ps_arn_cache = {}
group_id_cache = {}
identity_store_id_cache = {}

def get_identity_store_id(instance_arn):
    """Finds the IdentityStoreId for a given Identity Center instance ARN."""
    if instance_arn in identity_store_id_cache:
        return identity_store_id_cache[instance_arn]

    paginator = sso_admin_client.get_paginator('list_instances')
    for page in paginator.paginate():
        for instance in page.get('Instances', []):
            if instance.get('InstanceArn') == instance_arn:
                identity_store_id = instance['IdentityStoreId']
                identity_store_id_cache[instance_arn] = identity_store_id
                logger.info(f"Found IdentityStoreId: {identity_store_id} for instance {instance_arn}")
                return identity_store_id
    raise ValueError(f"Could not find Identity Store ID for instance ARN: {instance_arn}")

def get_group_id_by_name(identity_store_id, group_name):
    """Finds a group's ID by its display name, with caching."""
    if group_name in group_id_cache:
        return group_id_cache[group_name]

    try:
        response = identity_store_client.list_groups(
            IdentityStoreId=identity_store_id,
            Filters=[{'AttributePath': 'DisplayName', 'AttributeValue': group_name}]
        )
        groups = response.get('Groups', [])
        if not groups:
            raise ValueError(f"Group with name '{group_name}' not found in Identity Store {identity_store_id}.")
        if len(groups) > 1:
            logger.warning(f"Found {len(groups)} groups with name '{group_name}'. Using the first one found.")
        
        group_id = groups[0]['GroupId']
        group_id_cache[group_name] = group_id
        return group_id
    except Exception as e:
        logger.error(f"Error looking up group '{group_name}': {e}")
        raise

def get_permission_set_arn_by_name(instance_arn, name):
    """Finds the ARN for a permission set by its name, with caching."""
    if name in ps_arn_cache:
        return ps_arn_cache[name]

    paginator = sso_admin_client.get_paginator('list_permission_sets')
    for page in paginator.paginate(InstanceArn=instance_arn):
        for ps_arn in page.get('PermissionSets', []):
            ps_details = sso_admin_client.describe_permission_set(
                InstanceArn=instance_arn, PermissionSetArn=ps_arn
            )
            if ps_details['PermissionSet']['Name'] == name:
                ps_arn_cache[name] = ps_arn
                return ps_arn
    raise ValueError(f"Permission Set with name '{name}' not found.")

def get_assignments_from_props(props):
    """Parses the YAML property and returns a set of assignment tuples."""
    assignments = set()
    instance_arn = props['IdentityCenterInstanceArn']
    config_str = props.get('AssignmentsYaml', '{}')
    config = yaml.safe_load(config_str)
    
    # Updated path to the assignments list
    assignment_defs = config.get('identityCenter', {}).get('identityCenterAssignments', [])

    if not assignment_defs:
        logger.warning("AssignmentsYaml is empty or no identityCenterAssignments found. No assignments to process.")
        return assignments

    identity_store_id = get_identity_store_id(instance_arn)

    for assignment_def in assignment_defs:
        name = assignment_def['name']
        ps_name = assignment_def['permissionSetName']
        principal_id = assignment_def.get('principalId')
        principal_name = assignment_def.get('principalName')
        principal_type = assignment_def['principalType']
        accounts = assignment_def.get('deploymentTargets', {}).get('accounts', [])
        
        if principal_name and not principal_id:
            logger.info(f"Looking up Principal ID for group name: '{principal_name}'")
            resolved_principal_id = get_group_id_by_name(identity_store_id, principal_name)
        elif principal_id and not principal_name:
            resolved_principal_id = principal_id
        else:
            raise ValueError(f"For assignment '{name}', specify either 'principalName' or 'principalId', but not both.")

        logger.info(f"Processing definition '{name}': PS '{ps_name}', Principal '{resolved_principal_id}'")
        permission_set_arn = get_permission_set_arn_by_name(instance_arn, ps_name)

        for account_id in accounts:
            assignments.add((permission_set_arn, resolved_principal_id, principal_type, str(account_id)))
    
    return assignments

# --- Main Handler and CRUD Logic (largely unchanged) ---

def handler(event, context):
    logger.info("Received event: %s", json.dumps(event))
    request_type = event['RequestType']
    event['PhysicalResourceId'] = f"{event['StackId']}-{event['LogicalResourceId']}"
    try:
        if request_type == 'Create': handle_create(event)
        elif request_type == 'Update': handle_update(event)
        elif request_type == 'Delete': handle_delete(event)
        else: raise ValueError(f"Unsupported RequestType: {request_type}")
        send_response(event, 'SUCCESS', {"Message": "Resource operation successful."})
    except Exception as e:
        logger.error("Handler failed: %s", str(e), exc_info=True)
        send_response(event, 'FAILED', {"Message": str(e)})

def handle_create(event):
    logger.info("Handling Create request.")
    props = event['ResourceProperties']
    instance_arn = props['IdentityCenterInstanceArn']
    desired_assignments = get_assignments_from_props(props)
    for ps_arn, principal_id, principal_type, account_id in desired_assignments:
        logger.info(f"CREATING: PS={ps_arn}, Principal={principal_id}, Account={account_id}")
        provision_permission_set(instance_arn, ps_arn, account_id)
        create_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id)

def handle_delete(event):
    logger.info("Handling Delete request.")
    props = event['ResourceProperties']
    instance_arn = props['IdentityCenterInstanceArn']
    assignments_to_delete = get_assignments_from_props(props)
    for ps_arn, principal_id, principal_type, account_id in assignments_to_delete:
        logger.info(f"DELETING: PS={ps_arn}, Principal={principal_id}, Account={account_id}")
        delete_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id)

def handle_update(event):
    logger.info("Handling Update request.")
    old_props = event['OldResourceProperties']
    new_props = event['ResourceProperties']
    instance_arn = new_props['IdentityCenterInstanceArn']
    old_assignments = get_assignments_from_props(old_props)
    new_assignments = get_assignments_from_props(new_props)
    to_create = new_assignments - old_assignments
    to_delete = old_assignments - new_assignments
    logger.info(f"Update summary: {len(to_create)} to create, {len(to_delete)} to delete.")
    for ps_arn, principal_id, principal_type, account_id in to_delete:
        logger.info(f"DELETING (from update): PS={ps_arn}, Principal={principal_id}, Account={account_id}")
        delete_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id)
    for ps_arn, principal_id, principal_type, account_id in to_create:
        logger.info(f"CREATING (from update): PS={ps_arn}, Principal={principal_id}, Account={account_id}")
        provision_permission_set(instance_arn, ps_arn, account_id)
        create_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id)

# --- SSO Admin Actions and Polling (unchanged) ---

def provision_permission_set(instance_arn, ps_arn, account_id):
    logger.info(f"Provisioning PermissionSet {ps_arn} to account {account_id}")
    try:
        req = sso_admin_client.provision_permission_set(
            InstanceArn=instance_arn, PermissionSetArn=ps_arn,
            TargetType='AWS_ACCOUNT', TargetId=account_id
        )
        wait_for_provisioning_status(instance_arn, req['PermissionSetProvisioningStatus']['RequestId'])
        logger.info(f"PermissionSet {ps_arn} provisioned successfully to account {account_id}.")
    except Exception as e:
        logger.warning(f"Could not provision permission set (may already be in progress or complete): {e}")

def create_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id):
    logger.info(f"Creating assignment for Principal {principal_id} in account {account_id}")
    try:
        req = sso_admin_client.create_account_assignment(
            InstanceArn=instance_arn, TargetId=account_id, TargetType='AWS_ACCOUNT',
            PermissionSetArn=ps_arn, PrincipalType=principal_type, PrincipalId=principal_id
        )
        wait_for_assignment_status('CREATE', instance_arn, req['AccountAssignmentCreationStatus']['RequestId'])
        logger.info("Account assignment created successfully.")
    except sso_admin_client.exceptions.ConflictException:
        logger.warning(f"Assignment for {account_id} and {principal_id} already exists, skipping creation.")

def delete_assignment(instance_arn, ps_arn, principal_id, principal_type, account_id):
    logger.info(f"Deleting assignment for Principal {principal_id} in account {account_id}")
    try:
        req = sso_admin_client.delete_account_assignment(
            InstanceArn=instance_arn, TargetId=account_id, TargetType='AWS_ACCOUNT',
            PermissionSetArn=ps_arn, PrincipalType=principal_type, PrincipalId=principal_id
        )
        wait_for_assignment_status('DELETE', instance_arn, req['AccountAssignmentDeletionStatus']['RequestId'])
        logger.info("Account assignment deleted successfully.")
    except sso_admin_client.exceptions.ResourceNotFoundException:
        logger.warning("Account assignment not found, assuming it was already deleted.")

def wait_for_provisioning_status(instance_arn, request_id, timeout_seconds=600, delay_seconds=15):
    start_time = time.time()
    while time.time() - start_time < timeout_seconds:
        res = sso_admin_client.describe_permission_set_provisioning_status(
            InstanceArn=instance_arn, ProvisionPermissionSetRequestId=request_id
        )
        status = res['PermissionSetProvisioningStatus']['Status']
        logger.info(f"Polling provisioning request {request_id}... status is {status}")
        if status == 'SUCCEEDED': return
        if status == 'FAILED': raise RuntimeError(f"Provisioning failed: {res['PermissionSetProvisioningStatus'].get('FailureReason')}")
        if status == 'IN_PROGRESS': time.sleep(delay_seconds)
        else: return
    raise TimeoutError("Timeout waiting for permission set provisioning.")

def wait_for_assignment_status(action, instance_arn, request_id, timeout_seconds=600, delay_seconds=15):
    start_time = time.time()
    while time.time() - start_time < timeout_seconds:
        if action == 'CREATE':
            res = sso_admin_client.describe_account_assignment_creation_status(
                InstanceArn=instance_arn, AccountAssignmentCreationRequestId=request_id)
            status_details = res['AccountAssignmentCreationStatus']
        else: # DELETE
            res = sso_admin_client.describe_account_assignment_deletion_status(
                InstanceArn=instance_arn, AccountAssignmentDeletionRequestId=request_id)
            status_details = res['AccountAssignmentDeletionStatus']
        
        status = status_details['Status']
        logger.info(f"Polling assignment request {request_id} for {action}... status is {status}")
        if status == 'SUCCEEDED': return
        if status == 'FAILED': raise RuntimeError(f"Assignment {action} failed: {status_details.get('FailureReason')}")
        time.sleep(delay_seconds)
    raise TimeoutError(f"Timeout waiting for account assignment {action}.")

def send_response(event, response_status, response_data):
    log_stream_name = os.environ.get('AWS_LAMBDA_LOG_STREAM_NAME', 'local-dev')
    response_body = json.dumps({
        'Status': response_status, 'Reason': f"See logs in CloudWatch Log Stream: {log_stream_name}",
        'PhysicalResourceId': event['PhysicalResourceId'], 'StackId': event['StackId'],
        'RequestId': event['RequestId'], 'LogicalResourceId': event['LogicalResourceId'],
        'Data': response_data
    }).encode('utf-8')
    headers = {'Content-Type': '', 'Content-Length': str(len(response_body))}
    req = urllib.request.Request(event['ResponseURL'], data=response_body, method='PUT', headers=headers)
    try:
        with urllib.request.urlopen(req) as response:
            logger.info(f"CFN response status code: {response.getcode()}")
    except Exception as e:
        logger.error(f"Failed to send response to CloudFormation: {e}")


