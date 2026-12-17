"""
make_fixture.py - Gera fixture.json: respostas FALSAS da API AWS usadas pelo stub do boto3 nos testes.

Formato: {"<servico>.<operacao>[@<regiao>]": resposta}
  - resposta comum: o dict que a API devolveria
  - {"__error__": "Codigo"}: a chamada levanta ClientError com esse codigo
  - {"__by__": "Parametro", "<valor>": resposta, "__default__": resposta}: resposta por valor de parametro
A conta falsa (111122223333, alias empresa-prod) tem problemas PLANTADOS de proposito; os testes
conferem que cada um e detectado. Ao criar uma regra nova, plante aqui o cenario e adicione o check_id
esperado em tests/run_tests.py (EXPECTED_CHECKS).
"""
import datetime as _dt
import json
import os
import sys

_NOW = _dt.datetime.now(_dt.timezone.utc)
D = lambda days: (_NOW + _dt.timedelta(days=days)).strftime("%Y-%m-%d")  # noqa: E731  datas relativas a hoje (fixture nao envelhece)
R="sa-east-1"; U="us-east-1"; A="111122223333"
F={}
def put(k,v,region=None): F[k+(f"@{region}" if region else "")]=v
put("sts.get_caller_identity",{"Account":A,"Arn":f"arn:aws:sts::{A}:assumed-role/SecurityAudit/claude"})
put("ec2.describe_regions",{"Regions":[{"RegionName":U},{"RegionName":R}]})
# IAM
cred="user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,cert_1_last_rotated,cert_2_active,cert_2_last_rotated\n"
cred+=f"<root_account>,arn:aws:iam::{A}:root,2019-01-01T00:00:00+00:00,not_supported,"+D(-7)+"T10:00:00+00:00,not_supported,not_supported,false,true,2020-01-01T00:00:00+00:00,"+D(-60)+"T00:00:00+00:00,us-east-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
cred+=f"joao.dev,arn:aws:iam::{A}:user/joao.dev,2021-03-01T00:00:00+00:00,true,"+D(-2)+"T00:00:00+00:00,2024-01-01T00:00:00+00:00,N/A,false,true,2022-05-01T00:00:00+00:00,"+D(-1)+"T00:00:00+00:00,sa-east-1,ec2,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
cred+=f"ci-legacy,arn:aws:iam::{A}:user/ci-legacy,2020-03-01T00:00:00+00:00,false,N/A,N/A,N/A,false,true,2020-03-01T00:00:00+00:00,2025-01-10T00:00:00+00:00,sa-east-1,s3,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A\n"
put("iam.generate_credential_report",{"State":"COMPLETE"})
put("iam.get_credential_report",{"Content":cred})
put("iam.get_account_summary",{"SummaryMap":{"AccountMFAEnabled":0,"AccountAccessKeysPresent":1}})
put("iam.get_account_password_policy",{"PasswordPolicy":{"MinimumPasswordLength":8,"PasswordReusePrevention":0}})
put("iam.list_account_aliases",{"AccountAliases":["empresa-prod"]})
put("iam.get_account_authorization_details",{
 "UserDetailList":[{"UserName":"joao.dev","Arn":f"arn:aws:iam::{A}:user/joao.dev","AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],"UserPolicyList":[]},
                   {"UserName":"ci-legacy","Arn":f"arn:aws:iam::{A}:user/ci-legacy","AttachedManagedPolicies":[{"PolicyName":"S3Full","PolicyArn":"arn:aws:iam::aws:policy/AmazonS3FullAccess"}]},
                   # v4: usuario de suporte que pode criar chave/senha para QUALQUER usuario (escalada de privilegio)
                   {"UserName":"suporte.n1","Arn":f"arn:aws:iam::{A}:user/suporte.n1","AttachedManagedPolicies":[],
                    "UserPolicyList":[{"PolicyName":"helpdesk","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":["iam:CreateAccessKey","iam:UpdateLoginProfile","iam:CreateLoginProfile","iam:List*"],"Resource":"*"}]}}]}],
 "GroupDetailList":[],
 "RoleDetailList":[
  {"RoleName":"github-deploy","Arn":f"arn:aws:iam::{A}:role/github-deploy","Path":"/","CreateDate":"2024-01-01T00:00:00Z","RoleLastUsed":{"LastUsedDate":D(-1)+"T00:00:00Z"},
   "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":f"arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com"},"Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"token.actions.githubusercontent.com:aud":"sts.amazonaws.com"}}}]},
   "AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],"RolePolicyList":[]},
  {"RoleName":"vendor-monitoring","Arn":f"arn:aws:iam::{A}:role/vendor-monitoring","Path":"/","CreateDate":"2022-01-01T00:00:00Z",
   "AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::999988887777:root"},"Action":"sts:AssumeRole"}]},
   "AttachedManagedPolicies":[{"PolicyArn":"arn:aws:iam::aws:policy/ReadOnlyAccess"}],"RolePolicyList":[]},
  {"RoleName":"old-batch-role","Arn":f"arn:aws:iam::{A}:role/old-batch-role","Path":"/","CreateDate":"2021-01-01T00:00:00Z",
   "AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]},"AttachedManagedPolicies":[],"RolePolicyList":[]},
  # v4: role de CI que pode passar qualquer role para uma Lambda nova (escalada de privilegio via iam:PassRole)
  {"RoleName":"ci-runner","Arn":f"arn:aws:iam::{A}:role/ci-runner","Path":"/","CreateDate":"2023-05-01T00:00:00Z","RoleLastUsed":{"LastUsedDate":D(-2)+"T00:00:00Z"},
   "AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"Service":"codebuild.amazonaws.com"},"Action":"sts:AssumeRole"}]},
   "AttachedManagedPolicies":[],"RolePolicyList":[{"PolicyName":"deploy-lambda","PolicyDocument":{"Statement":[{"Effect":"Allow","Action":["iam:PassRole","lambda:CreateFunction","lambda:InvokeFunction","lambda:UpdateFunctionCode"],"Resource":"*"}]}}]},
  {"RoleName":"lambda-ops-admin","Arn":f"arn:aws:iam::{A}:role/lambda-ops-admin","Path":"/","CreateDate":"2022-08-01T00:00:00Z","RoleLastUsed":{"LastUsedDate":D(-5)+"T00:00:00Z"},
   "AssumeRolePolicyDocument":{"Statement":[{"Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]},
   "AttachedManagedPolicies":[{"PolicyName":"AdministratorAccess","PolicyArn":"arn:aws:iam::aws:policy/AdministratorAccess"}],"RolePolicyList":[]},
  {"RoleName":"AWSServiceRoleForRDS","Arn":f"arn:aws:iam::{A}:role/aws-service-role/x","Path":"/aws-service-role/","CreateDate":"2021-01-01T00:00:00Z","AssumeRolePolicyDocument":{"Statement":[]}}],
 "Policies":[{"PolicyName":"god-mode","Arn":f"arn:aws:iam::{A}:policy/god-mode","AttachmentCount":2,"PolicyVersionList":[{"IsDefaultVersion":True,"Document":{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}}]}]})
put("iam.list_open_id_connect_providers",{"OpenIDConnectProviderList":[{"Arn":f"arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com"}]})
put("iam.get_open_id_connect_provider",{"Url":"token.actions.githubusercontent.com","ClientIDList":["sts.amazonaws.com"]})
put("iam.list_saml_providers",{"SAMLProviderList":[]})
put("iam.list_server_certificates",{"ServerCertificateMetadataList":[{"ServerCertificateName":"legacy-2019","Arn":f"arn:aws:iam::{A}:server-certificate/legacy-2019","Expiration":"2021-05-01T00:00:00Z"}]})
put("account.get_alternate_contact",{"__error__":"ResourceNotFoundException"})
put("organizations.describe_organization",{"Organization":{"Id":"o-abc","MasterAccountId":"000011112222"}})
put("s3control.get_public_access_block",{"__error__":"NoSuchPublicAccessBlockConfiguration"})
put("shield.get_subscription_state",{"SubscriptionState":"INACTIVE"})
# S3
put("s3.list_buckets",{"Buckets":[{"Name":"empresa-site-assets"},{"Name":"empresa-backups-db"},{"Name":"empresa-logs"}]})
put("s3.get_bucket_location",{"LocationConstraint":R})
put("s3.get_bucket_policy_status",{"__by__":"Bucket","empresa-site-assets":{"PolicyStatus":{"IsPublic":True}},"__default__":{"PolicyStatus":{"IsPublic":False}}})
put("s3.get_bucket_policy",{"__by__":"Bucket","empresa-site-assets":{"Policy":json.dumps({"Statement":[{"Effect":"Allow","Principal":"*","Action":"s3:GetObject","Resource":"arn:aws:s3:::empresa-site-assets/*"}]})},
  "empresa-logs":{"Policy":json.dumps({"Statement":[{"Effect":"Deny","Principal":"*","Action":"s3:*","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}}]})},"__default__":{}})
put("s3.get_bucket_acl",{"__by__":"Bucket","empresa-backups-db":{"Grants":[{"Grantee":{"Type":"Group","URI":"http://acs.amazonaws.com/groups/global/AllUsers"},"Permission":"READ"}]},"__default__":{"Grants":[]}})
put("s3.get_bucket_encryption",{"ServerSideEncryptionConfiguration":{"Rules":[{"ApplyServerSideEncryptionByDefault":{"SSEAlgorithm":"AES256"}}]}})
put("s3.get_bucket_versioning",{"__by__":"Bucket","empresa-logs":{"Status":"Enabled"},"__default__":{}})
put("s3.get_bucket_logging",{})
put("s3.get_bucket_lifecycle_configuration",{"__error__":"NoSuchLifecycleConfiguration"})
put("s3.get_object_lock_configuration",{"__error__":"ObjectLockConfigurationNotFoundError"})
put("s3.get_bucket_ownership_controls",{"OwnershipControls":{"Rules":[{"ObjectOwnership":"ObjectWriter"}]}})
put("s3.get_bucket_website",{"__error__":"NoSuchWebsiteConfiguration"})
put("s3.get_bucket_replication",{"__error__":"ReplicationConfigurationNotFoundError"})
put("s3.get_public_access_block",{"__error__":"NoSuchPublicAccessBlockConfiguration"})
# CloudFront
put("cloudfront.list_distributions",{"DistributionList":{"Items":[{"Id":"E1ABC","ARN":f"arn:aws:cloudfront::{A}:distribution/E1ABC","DomainName":"d111.cloudfront.net","Status":"Deployed"}]}})
put("cloudfront.get_distribution_config",{"DistributionConfig":{"Enabled":True,"Aliases":{"Items":["www.empresa.com.br"]},"Logging":{"Enabled":False},
  "ViewerCertificate":{"ACMCertificateArn":"arn:aws:acm:us-east-1:x","MinimumProtocolVersion":"TLSv1"},
  "DefaultCacheBehavior":{"ViewerProtocolPolicy":"allow-all","TargetOriginId":"s3"},
  "Origins":{"Items":[{"Id":"s3","DomainName":"empresa-site-assets.s3.amazonaws.com","S3OriginConfig":{"OriginAccessIdentity":""}},
                      {"Id":"api","DomainName":"api-origin.empresa.com.br","CustomOriginConfig":{"OriginProtocolPolicy":"http-only","OriginSslProtocols":{"Items":["TLSv1.2"]}}}]},
  "WebACLId":""}})
put("wafv2.list_web_acls",{"WebACLs":[]})
# Route53
put("route53.list_hosted_zones",{"HostedZones":[{"Id":"/hostedzone/Z1","Name":"empresa.com.br.","Config":{"PrivateZone":False},"ResourceRecordSetCount":6},{"Id":"/hostedzone/Z2","Name":"antigo.com.","Config":{"PrivateZone":False},"ResourceRecordSetCount":2}]})
put("route53.list_resource_record_sets",{"__by__":"HostedZoneId","Z1":{"ResourceRecordSets":[
  {"Name":"empresa.com.br.","Type":"NS","ResourceRecords":[{"Value":"ns-1.awsdns"}]},
  {"Name":"promo.empresa.com.br.","Type":"CNAME","ResourceRecords":[{"Value":"promo-2023-empresa.s3-website-sa-east-1.amazonaws.com"}]},
  {"Name":"old-app.empresa.com.br.","Type":"CNAME","ResourceRecords":[{"Value":"oldapp-prod.sa-east-1.elasticbeanstalk.com"}]},
  {"Name":"docs.empresa.com.br.","Type":"CNAME","ResourceRecords":[{"Value":"empresa.github.io"}]},
  {"Name":"www.empresa.com.br.","Type":"A","AliasTarget":{"DNSName":"d111.cloudfront.net."}},
  {"Name":"api.empresa.com.br.","Type":"A","AliasTarget":{"DNSName":"dualstack.alb-public-123.sa-east-1.elb.amazonaws.com."}}]},
  "Z2":{"ResourceRecordSets":[{"Name":"antigo.com.","Type":"NS","ResourceRecords":[{"Value":"x"}]},{"Name":"antigo.com.","Type":"SOA","ResourceRecords":[{"Value":"x"}]}]}})
put("route53.get_dnssec",{"Status":{"ServeSignature":"NOT_SIGNING"}})
put("route53domains.list_domains",{"Domains":[{"DomainName":"empresa.com.br","AutoRenew":False,"TransferLock":False,"Expiry":D(15)+"T00:00:00Z"}]})
# TA / Health
put("trustedadvisor.list_recommendations",{"__error__":"AccessDeniedException"})
put("support.describe_trusted_advisor_checks",{"__error__":"SubscriptionRequiredException"})
put("health.describe_events",{"__error__":"SubscriptionRequiredException"})
# EC2 (sa-east-1)
put("ec2.describe_instances",{"Reservations":[{"Instances":[
 {"InstanceId":"i-0aaa111","State":{"Name":"running"},"MetadataOptions":{"HttpTokens":"optional","HttpEndpoint":"enabled"},"PublicIpAddress":"18.1.2.3","SecurityGroups":[{"GroupId":"sg-web"}],"Tags":[{"Key":"Name","Value":"bastion"}],"ImageId":"ami-old","BlockDeviceMappings":[{"Ebs":{"VolumeId":"vol-1"}}]},
 {"InstanceId":"i-0bbb222","State":{"Name":"running"},"MetadataOptions":{"HttpTokens":"required"},"SecurityGroups":[{"GroupId":"sg-app"}],"Tags":[{"Key":"Name","Value":"app-legacy"}],"ImageId":"ami-x","BlockDeviceMappings":[{"Ebs":{"VolumeId":"vol-2"}}]},
 {"InstanceId":"i-0ccc333","State":{"Name":"stopped"},"StateTransitionReason":"User initiated (2025-06-01 10:00:00 GMT)","SecurityGroups":[],"Tags":[]}]}]},R)
put("ec2.describe_volumes",{"Volumes":[{"VolumeId":"vol-1","State":"in-use","Encrypted":False,"Size":30},{"VolumeId":"vol-2","State":"in-use","Encrypted":True,"Size":100},{"VolumeId":"vol-orphan","State":"available","Encrypted":True,"Size":500,"CreateTime":"2024-02-01T00:00:00Z"}]},R)
put("ec2.describe_snapshots",{"__by__":"RestorableByUserIds","['all']":{"Snapshots":[{"SnapshotId":"snap-public1"}]},"__default__":{"Snapshots":[{"SnapshotId":"snap-old1","StartTime":"2023-01-01T00:00:00Z","Encrypted":False,"VolumeId":"vol-x","Description":"manual"}]}},R)
put("ec2.describe_images",{"Images":[{"ImageId":"ami-pub","Public":True,"Name":"golden-2022","CreationDate":"2022-02-01T00:00:00.000Z"}]},R)
put("ec2.describe_addresses",{"Addresses":[{"PublicIp":"54.1.1.1","AllocationId":"eipalloc-1"}]},R)
put("ec2.describe_security_groups",{"SecurityGroups":[
 {"GroupId":"sg-web","GroupName":"web","IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]},{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
 {"GroupId":"sg-db","GroupName":"db","IpPermissions":[{"IpProtocol":"tcp","FromPort":5432,"ToPort":5432,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
 {"GroupId":"sg-app","GroupName":"app","IpPermissions":[{"IpProtocol":"icmp","FromPort":-1,"ToPort":-1,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
 {"GroupId":"sg-def","GroupName":"default","IpPermissions":[{"IpProtocol":"-1","UserIdGroupPairs":[{"GroupId":"sg-def"}]}],"IpPermissionsEgress":[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]},
 {"GroupId":"sg-old","GroupName":"temp-test","IpPermissions":[{"IpProtocol":"-1","IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}]},R)
put("ec2.describe_network_interfaces",{"NetworkInterfaces":[{"NetworkInterfaceId":"eni-1","Groups":[{"GroupId":"sg-web"}],"Association":{"PublicIp":"18.1.2.3"},"VpcId":"vpc-prod"},{"NetworkInterfaceId":"eni-2","Groups":[{"GroupId":"sg-app"}],"VpcId":"vpc-prod"},{"NetworkInterfaceId":"eni-3","Groups":[{"GroupId":"sg-db"}],"VpcId":"vpc-prod","Association":{"PublicIp":"18.9.9.9"}}]},R)
put("ec2.describe_vpcs",{"Vpcs":[{"VpcId":"vpc-prod","IsDefault":False}]},R)
put("ec2.describe_vpcs",{"Vpcs":[{"VpcId":"vpc-default-use1","IsDefault":True}]},U)
put("ec2.describe_subnets",{"Subnets":[{"SubnetId":"subnet-a","AvailabilityZone":"sa-east-1a","VpcId":"vpc-prod"},{"SubnetId":"subnet-b","AvailabilityZone":"sa-east-1b","VpcId":"vpc-prod"}]},R)
put("ec2.describe_flow_logs",{"FlowLogs":[]})
put("ec2.get_ebs_encryption_by_default",{"EbsEncryptionByDefault":False})
put("ec2.get_image_block_public_access_state",{"ImageBlockPublicAccessState":"unblocked"})
put("ec2.get_snapshot_block_public_access_state",{"State":"unblocked"})
put("ec2.describe_vpn_connections",{"VpnConnections":[{"VpnConnectionId":"vpn-1","State":"available","VgwTelemetry":[{"OutsideIpAddress":"1.1.1.1","Status":"UP"},{"OutsideIpAddress":"2.2.2.2","Status":"DOWN"}],"Options":{"TunnelOptions":[{"IkeVersions":[{"Value":"ikev1"}],"Phase1DHGroupNumbers":[{"Value":2}]}]}}]},R)
put("ec2.describe_launch_templates",{"LaunchTemplates":[{"LaunchTemplateId":"lt-1"}]},R)
put("ec2.describe_launch_template_versions",{"LaunchTemplateVersions":[{"LaunchTemplateId":"lt-1","LaunchTemplateName":"app-lt","LaunchTemplateData":{"ImageId":"ami-x","MetadataOptions":{"HttpTokens":"optional"}}}]},R)
put("ssm.describe_instance_information",{"InstanceInformationList":[{"InstanceId":"i-0bbb222","PlatformName":"Ubuntu","PlatformVersion":"18.04","AgentVersion":"3.1.0","IsLatestVersion":False}]},R)
put("ssm.list_resource_compliance_summaries",{"ResourceComplianceSummaryItems":[{"ResourceId":"i-0bbb222","Status":"NON_COMPLIANT","OverallSeverity":"CRITICAL","NonCompliantSummary":{"NonCompliantCount":37}}]},R)
put("ssm.describe_parameters",{"Parameters":[{"Name":"/prod/db/password","Type":"String"},{"Name":"/prod/feature-flag","Type":"String"}]},R)
put("ssm.get_service_setting",{"ServiceSetting":{"SettingValue":"Enable"}},R)
# ELB
put("elbv2.describe_load_balancers",{"LoadBalancers":[{"LoadBalancerArn":"arn:lb/app/alb-public","LoadBalancerName":"alb-public","Type":"application","Scheme":"internet-facing","DNSName":"alb-public-123.sa-east-1.elb.amazonaws.com","AvailabilityZones":[{"ZoneName":"sa-east-1a"},{"ZoneName":"sa-east-1b"}]},
  {"LoadBalancerArn":"arn:lb/net/nlb-old","LoadBalancerName":"nlb-old","Type":"network","Scheme":"internal","DNSName":"nlb-old.elb","AvailabilityZones":[{"ZoneName":"sa-east-1a"}]}]},R)
put("elbv2.describe_listeners",{"__by__":"LoadBalancerArn","arn:lb/app/alb-public":{"Listeners":[{"ListenerArn":"l1","Protocol":"HTTP","Port":80,"DefaultActions":[{"Type":"forward"}]},{"ListenerArn":"l2","Protocol":"HTTPS","Port":443,"SslPolicy":"ELBSecurityPolicy-2016-08","DefaultActions":[{"Type":"forward"}]}]},"__default__":{"Listeners":[]}},R)
put("elbv2.describe_rules",{"Rules":[]},R)
put("elbv2.describe_load_balancer_attributes",{"Attributes":[{"Key":"access_logs.s3.enabled","Value":"false"},{"Key":"deletion_protection.enabled","Value":"false"},{"Key":"routing.http.drop_invalid_header_fields.enabled","Value":"false"}]},R)
put("elbv2.describe_target_groups",{"TargetGroups":[{"TargetGroupArn":"tg1","TargetGroupName":"tg-app","LoadBalancerArns":["arn:lb/app/alb-public"]},{"TargetGroupArn":"tg2","TargetGroupName":"tg-orfao","LoadBalancerArns":[]}]},R)
put("elbv2.describe_target_health",{"__by__":"TargetGroupArn","tg1":{"TargetHealthDescriptions":[{"Target":{"Id":"i-0bbb222"},"TargetHealth":{"State":"unhealthy"}}]},"__default__":{"TargetHealthDescriptions":[]}},R)
put("elb.describe_load_balancers",{"LoadBalancerDescriptions":[{"LoadBalancerName":"clb-legado","ListenerDescriptions":[{"Listener":{"Protocol":"HTTP","LoadBalancerPort":80}}],"Instances":[]}]},R)
# ACM
put("acm.list_certificates",{"CertificateSummaryList":[{"CertificateArn":"c1"},{"CertificateArn":"c2"},{"CertificateArn":"c3"}]},R)
put("acm.describe_certificate",{"__by__":"CertificateArn","c1":{"Certificate":{"CertificateArn":"c1","DomainName":"api.empresa.com.br","Status":"EXPIRED","NotAfter":D(-30)+"T00:00:00Z","InUseBy":["arn:lb/app/alb-public"],"KeyAlgorithm":"RSA-2048","Type":"IMPORTED"}},
  "c2":{"Certificate":{"CertificateArn":"c2","DomainName":"old.empresa.com.br","Status":"ISSUED","NotAfter":D(120)+"T00:00:00Z","InUseBy":[],"KeyAlgorithm":"RSA-2048","Type":"AMAZON_ISSUED"}},
  "c3":{"Certificate":{"CertificateArn":"c3","DomainName":"*.empresa.com.br","Status":"ISSUED","NotAfter":D(240)+"T00:00:00Z","InUseBy":["x"],"KeyAlgorithm":"EC-prime256v1","Type":"AMAZON_ISSUED","RenewalEligibility":"ELIGIBLE"}}},R)
# RDS
put("rds.describe_db_instances",{"DBInstances":[{"DBInstanceIdentifier":"pg-prod","DBInstanceArn":"arn:rds:pg-prod","Engine":"postgres","EngineVersion":"13.7","PubliclyAccessible":True,"StorageEncrypted":False,"MultiAZ":False,"BackupRetentionPeriod":1,"DeletionProtection":False,"AutoMinorVersionUpgrade":False,"CACertificateIdentifier":"rds-ca-rsa2048-g1","CertificateDetails":{"ValidTill":"2027-12-01T00:00:00Z"},"DBParameterGroups":[{"DBParameterGroupName":"pg13-custom"}],"VpcSecurityGroups":[{"VpcSecurityGroupId":"sg-db"}],"Endpoint":{"Address":"pg-prod.xxx.rds.amazonaws.com","Port":5432},"DBInstanceStatus":"available"},
 {"DBInstanceIdentifier":"aurora-1","DBInstanceArn":"arn:rds:aurora-1","Engine":"aurora-mysql","EngineVersion":"8.0.mysql_aurora.3.04.0","DBClusterIdentifier":"aurora-prod","AutoMinorVersionUpgrade":True,"CertificateDetails":{"ValidTill":"2027-12-01T00:00:00Z"},"CACertificateIdentifier":"rds-ca-rsa2048-g1"}]},R)
put("rds.describe_db_clusters",{"DBClusters":[{"DBClusterIdentifier":"aurora-prod","DBClusterArn":"arn:rds:cluster:aurora-prod","Engine":"aurora-mysql","EngineVersion":"8.0.mysql_aurora.3.04.0","StorageEncrypted":True,"BackupRetentionPeriod":7,"DeletionProtection":True,"DBClusterParameterGroup":"aurora-cpg","DBClusterMembers":[{"DBInstanceIdentifier":"aurora-1"}],"EnabledCloudwatchLogsExports":["audit"]},
 {"DBClusterIdentifier":"docdb-prod","DBClusterArn":"arn:rds:cluster:docdb-prod","Engine":"docdb","EngineVersion":"4.0.0","StorageEncrypted":True,"BackupRetentionPeriod":1,"DeletionProtection":False,"DBClusterParameterGroup":"docdb-cpg","DBClusterMembers":[{"DBInstanceIdentifier":"d1"},{"DBInstanceIdentifier":"d2"}]}]},R)
put("rds.describe_db_snapshots",{"DBSnapshots":[{"DBSnapshotIdentifier":"pg-prod-pre-migracao-2023","DBSnapshotArn":"arn:snap1","SnapshotCreateTime":"2023-05-01T00:00:00Z","Encrypted":False,"Engine":"postgres","DBInstanceIdentifier":"pg-prod"}]},R)
put("rds.describe_db_snapshot_attributes",{"DBSnapshotAttributesResult":{"DBSnapshotAttributes":[{"AttributeName":"restore","AttributeValues":["all"]}]}},R)
put("rds.describe_db_parameters",{"Parameters":[{"ParameterName":"rds.force_ssl","ParameterValue":"0"}]},R)
put("rds.describe_db_cluster_parameters",{"__by__":"DBClusterParameterGroupName","aurora-cpg":{"Parameters":[{"ParameterName":"require_secure_transport","ParameterValue":"OFF"}]},"docdb-cpg":{"Parameters":[{"ParameterName":"tls","ParameterValue":"disabled"},{"ParameterName":"audit_logs","ParameterValue":"disabled"}]}},R)
put("rds.describe_db_engine_versions",{"__by__":"EngineVersion","13.7":{"DBEngineVersions":[{"Status":"available","ValidUpgradeTarget":[{"EngineVersion":"13.20","IsMajorVersionUpgrade":False},{"EngineVersion":"13.9","IsMajorVersionUpgrade":False},{"EngineVersion":"16.6","IsMajorVersionUpgrade":True},{"EngineVersion":"17.2","IsMajorVersionUpgrade":True}]}]},
  "8.0.mysql_aurora.3.04.0":{"DBEngineVersions":[{"Status":"available","ValidUpgradeTarget":[{"EngineVersion":"8.0.mysql_aurora.3.08.2","IsMajorVersionUpgrade":False}]}]},
  "4.0.0":{"DBEngineVersions":[{"Status":"available","ValidUpgradeTarget":[{"EngineVersion":"5.0.0","IsMajorVersionUpgrade":True}]}]}},R)
put("rds.describe_db_major_engine_versions",{"__by__":"Engine","postgres":{"DBMajorEngineVersions":[{"Engine":"postgres","MajorEngineVersion":"13","SupportedEngineLifecycles":[{"LifecycleSupportName":"open-source-rds-standard-support","LifecycleSupportStartDate":D(-1500)+"T00:00:00Z","LifecycleSupportEndDate":D(-60)+"T00:00:00Z"},{"LifecycleSupportName":"open-source-rds-extended-support","LifecycleSupportStartDate":D(-59)+"T00:00:00Z","LifecycleSupportEndDate":D(900)+"T00:00:00Z"}]}]},"__default__":{"DBMajorEngineVersions":[]}},R)
put("rds.describe_pending_maintenance_actions",{"PendingMaintenanceActions":[{"ResourceIdentifier":"arn:aws:rds:sa-east-1:1:db:pg-prod","PendingMaintenanceActionDetails":[{"Action":"system-update","Description":"New Operating System update is available"}]}]},R)
put("rds.describe_db_proxies",{"DBProxies":[]},R)
# ElastiCache
put("elasticache.describe_replication_groups",{"ReplicationGroups":[{"ReplicationGroupId":"redis-sessoes","ARN":"arn:ec:redis-sessoes","TransitEncryptionEnabled":False,"AtRestEncryptionEnabled":False,"AuthTokenEnabled":False,"AutomaticFailover":"disabled","MultiAZ":"disabled","SnapshotRetentionLimit":0,"Engine":"redis"}]},R)
put("elasticache.describe_cache_clusters",{"CacheClusters":[{"CacheClusterId":"redis-sessoes-001","ReplicationGroupId":"redis-sessoes","Engine":"redis","EngineVersion":"5.0.6"}]},R)
put("elasticache.describe_cache_engine_versions",{"CacheEngineVersions":[{"EngineVersion":"5.0.6"},{"EngineVersion":"6.2.6"},{"EngineVersion":"7.1.0"}]},R)
put("elasticache.describe_update_actions",{"UpdateActions":[{"ReplicationGroupId":"redis-sessoes","ServiceUpdateName":"elc-20251001-001","ServiceUpdateSeverity":"critical","ServiceUpdateType":"security-update","ServiceUpdateRecommendedApplyByDate":"2026-11-01"}]},R)
# OpenSearch
put("opensearch.list_domain_names",{"DomainNames":[{"DomainName":"logs-search"}]},R)
put("opensearch.describe_domains",{"DomainStatusList":[{"DomainName":"logs-search","ARN":"arn:es:logs-search","EngineVersion":"Elasticsearch_7.10","Endpoint":"search-logs.sa-east-1.es.amazonaws.com","AccessPolicies":json.dumps({"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"es:*","Resource":"*"}]}),
  "EncryptionAtRestOptions":{"Enabled":False},"NodeToNodeEncryptionOptions":{"Enabled":False},"DomainEndpointOptions":{"EnforceHTTPS":False,"TLSSecurityPolicy":"Policy-Min-TLS-1-0-2019-07"},"AdvancedSecurityOptions":{"Enabled":False},"ClusterConfig":{"InstanceCount":1,"ZoneAwarenessEnabled":False},"ServiceSoftwareOptions":{"UpdateAvailable":True,"CurrentVersion":"R20230101","NewVersion":"R20251101"}}]},R)
put("opensearch.get_compatible_versions",{"CompatibleVersions":[{"SourceVersion":"Elasticsearch_7.10","TargetVersions":["OpenSearch_1.3","OpenSearch_2.19"]}]},R)
# EKS
put("eks.list_clusters",{"clusters":["eks-prod"]},R)
put("eks.describe_cluster",{"cluster":{"name":"eks-prod","arn":"arn:eks:eks-prod","version":"1.29","platformVersion":"eks.20","endpoint":"https://ABC.gr7.sa-east-1.eks.amazonaws.com","resourcesVpcConfig":{"endpointPublicAccess":True,"publicAccessCidrs":["0.0.0.0/0"]},"logging":{"clusterLogging":[{"types":["api"],"enabled":True}]},"accessConfig":{"authenticationMode":"CONFIG_MAP"}}},R)
put("eks.list_nodegroups",{"nodegroups":["ng-1"]},R)
put("eks.describe_nodegroup",{"nodegroup":{"nodegroupName":"ng-1","version":"1.28","releaseVersion":"1.28.5-20240101","amiType":"AL2_x86_64","remoteAccess":{"ec2SshKey":"chave"},"scalingConfig":{"desiredSize":1},"subnets":["subnet-a"]}},R)
put("eks.list_addons",{"addons":["vpc-cni"]},R)
put("eks.describe_addon",{"addon":{"addonName":"vpc-cni","addonVersion":"v1.15.0-eksbuild.1","status":"ACTIVE"}},R)
put("eks.describe_addon_versions",{"addons":[{"addonName":"vpc-cni","addonVersions":[{"addonVersion":"v1.19.2-eksbuild.1","compatibilities":[{"defaultVersion":True}]},{"addonVersion":"v1.15.0-eksbuild.1","compatibilities":[{}]}]}]},R)
put("eks.list_insights",{"insights":[{"name":"Deprecated APIs removed in Kubernetes v1.32","category":"UPGRADE_READINESS","insightStatus":{"status":"ERROR","reason":"policy/v1beta1 em uso"}}]},R)
put("eks.describe_cluster_versions",{"clusterVersions":[{"clusterVersion":"1.29","versionStatus":"EXTENDED_SUPPORT","endOfStandardSupportDate":D(-300),"endOfExtendedSupportDate":D(300)},{"clusterVersion":"1.34","versionStatus":"STANDARD_SUPPORT","endOfStandardSupportDate":D(500)}]},R)
# ECS
put("ecs.list_clusters",{"clusterArns":["arn:ecs:cluster/prod"]},R)
put("ecs.describe_clusters",{"clusters":[{"clusterArn":"arn:ecs:cluster/prod","clusterName":"prod","settings":[{"name":"containerInsights","value":"disabled"}],"activeServicesCount":1}]},R)
put("ecs.list_services",{"serviceArns":["arn:ecs:service/prod/api"]},R)
put("ecs.describe_services",{"services":[{"serviceName":"api","serviceArn":"arn:ecs:service/prod/api","taskDefinition":"arn:td/api:42","desiredCount":1,"launchType":"FARGATE","platformVersion":"1.3.0","networkConfiguration":{"awsvpcConfiguration":{"assignPublicIp":"ENABLED"}},"enableExecuteCommand":True}]},R)
put("ecs.describe_task_definition",{"taskDefinition":{"family":"api","revision":42,"networkMode":"awsvpc","containerDefinitions":[{"name":"api","image":"nginx:latest","privileged":False,"environment":[{"name":"DB_PASSWORD","value":"supersecreto"},{"name":"LOG_LEVEL","value":"info"}],"logConfiguration":{"logDriver":"awslogs"}}]}},R)
put("ecs.list_task_definitions",{"taskDefinitionArns":["a"]*5},R)
# ECR
put("ecr.describe_repositories",{"repositories":[{"repositoryName":"api","repositoryArn":"arn:ecr:api","imageTagMutability":"MUTABLE","imageScanningConfiguration":{"scanOnPush":False}}]},R)
put("ecr.get_repository_policy",{"__error__":"RepositoryPolicyNotFoundException"},R)
put("ecr.get_lifecycle_policy",{"__error__":"LifecyclePolicyNotFoundException"},R)
put("ecr.get_registry_scanning_configuration",{"scanningConfiguration":{"scanType":"BASIC"}},R)
# Lambda
put("lambda.list_functions",{"Functions":[{"FunctionName":"thumb-generator","FunctionArn":"arn:lambda:thumb","Runtime":"nodejs16.x","LastModified":"2023-01-01T00:00:00.000+0000","Environment":{"Variables":{"API_KEY":"abc123","BUCKET":"x"}}},
 {"FunctionName":"webhook","FunctionArn":"arn:lambda:webhook","Runtime":"python3.10","LastModified":D(-30)+"T00:00:00.000+0000"}]},R)
put("lambda.list_function_url_configs",{"__by__":"FunctionName","webhook":{"FunctionUrlConfigs":[{"AuthType":"NONE","FunctionUrl":"https://abc.lambda-url.sa-east-1.on.aws/"}]},"__default__":{"FunctionUrlConfigs":[]}},R)
put("lambda.get_policy",{"__error__":"ResourceNotFoundException"},R)
# API GW
L="arn:aws:apigateway:sa-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:sa-east-1:111122223333:function:"
put("apigateway.get_rest_apis",{"items":[
 {"id":"a1b2","name":"public-api","endpointConfiguration":{"types":["REGIONAL"]}},
 {"id":"p9q8","name":"partner-api","endpointConfiguration":{"types":["REGIONAL"]},"securityPolicy":"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09","endpointAccessMode":"STRICT","disableExecuteApiEndpoint":True},
 {"id":"int1","name":"orders-internal","endpointConfiguration":{"types":["PRIVATE"]},"policy":json.dumps({"Statement":[{"Effect":"Allow","Principal":"*","Action":"execute-api:Invoke","Resource":"*","Condition":{"StringEquals":{"aws:SourceVpce":"vpce-1"}}}]})},
 {"id":"old0","name":"old-api-2021","endpointConfiguration":{"types":["EDGE"]}}]},R)
put("apigateway.get_stages",{"__by__":"restApiId","a1b2":{"item":[{"stageName":"prod","deploymentId":"d1"}]},
  "p9q8":{"item":[{"stageName":"v1","deploymentId":"d2","webAclArn":"arn:waf:partner","accessLogSettings":{"destinationArn":"x"}}]},
  "int1":{"item":[{"stageName":"prod","deploymentId":"d3","accessLogSettings":{"destinationArn":"x"}}]},"__default__":{"item":[]}},R)
put("apigateway.get_deployments",{"__by__":"restApiId","old0":{"items":[]},"__default__":{"items":[{"id":"d"}]}},R)
put("apigateway.get_authorizers",{"__by__":"restApiId","a1b2":{"items":[{"id":"au1","name":"jwt-lambda","type":"TOKEN","identitySource":"method.request.header.Authorization"},{"id":"au2","name":"cognito-clientes","type":"COGNITO_USER_POOLS","identitySource":"method.request.header.Authorization","providerARNs":["x"]}]},
  "p9q8":{"items":[{"id":"au3","name":"partner-auth","type":"REQUEST","identitySource":"method.request.header.X-Partner-Key"}]},"__default__":{"items":[]}},R)
put("apigateway.get_resources",{"__by__":"restApiId",
 "a1b2":{"items":[
  {"id":"r1","path":"/orders","resourceMethods":{
     "GET":{"authorizationType":"NONE","apiKeyRequired":False,"methodIntegration":{"type":"HTTP_PROXY","uri":"http://legacy-backend.empresa.com.br:8080/orders?token=SEGREDO","timeoutInMillis":10000}},
     "POST":{"authorizationType":"CUSTOM","authorizerId":"au1","methodIntegration":{"type":"AWS_PROXY","uri":L+"orders-create/invocations","timeoutInMillis":29000}},
     "OPTIONS":{"authorizationType":"NONE","methodIntegration":{"type":"MOCK","timeoutInMillis":29000}}}},
  {"id":"r2","path":"/health","resourceMethods":{"GET":{"authorizationType":"NONE","methodIntegration":{"type":"MOCK","timeoutInMillis":29000}}}},
  {"id":"r3","path":"/admin/users","resourceMethods":{"GET":{"authorizationType":"NONE","requestParameters":{"method.request.header.Authorization":True},"methodIntegration":{"type":"HTTP_PROXY","uri":"https://admin.internal.empresa.com.br/users","timeoutInMillis":29000}}}},
  {"id":"r4","path":"/files/{key}","resourceMethods":{"GET":{"authorizationType":"AWS_IAM","methodIntegration":{"type":"AWS","uri":"arn:aws:apigateway:sa-east-1:s3:path/empresa-backups-db/{key}","timeoutInMillis":29000}}}},
  {"id":"r5","path":"/v2/{proxy+}","resourceMethods":{"ANY":{"authorizationType":"COGNITO_USER_POOLS","authorizerId":"au2","methodIntegration":{"type":"HTTP_PROXY","connectionType":"VPC_LINK","uri":"http://nlb-interno/","timeoutInMillis":5000}}}},
  {"id":"r6","path":"/report","resourceMethods":{"GET":{"authorizationType":"NONE","apiKeyRequired":True,"methodIntegration":{"type":"AWS_PROXY","uri":L+"report/invocations","timeoutInMillis":12000}}}}]},
 "p9q8":{"items":[{"id":"r7","path":"/quotes","resourceMethods":{"GET":{"authorizationType":"CUSTOM","authorizerId":"au3","methodIntegration":{"type":"AWS_PROXY","uri":L+"quotes/invocations","timeoutInMillis":29000}}}}]},
 "int1":{"items":[{"id":"r8","path":"/sync","resourceMethods":{"POST":{"authorizationType":"NONE","methodIntegration":{"type":"HTTP_PROXY","connectionType":"VPC_LINK","uri":"http://x","timeoutInMillis":29000}}}}]},
 "old0":{"items":[{"id":"r9","path":"/v1/ping","resourceMethods":{"GET":{"authorizationType":"NONE","methodIntegration":{"type":"MOCK"}}}}]}},R)
put("apigateway.get_domain_names",{"items":[
 {"domainName":"api-legacy.empresa.com.br","securityPolicy":"TLS_1_0","endpointConfiguration":{"types":["REGIONAL"]},"regionalDomainName":"d-abc.execute-api.sa-east-1.amazonaws.com"},
 {"domainName":"partner.empresa.com.br","securityPolicy":"SecurityPolicy_TLS13_1_2_PFS_PQ_2025_09","endpointAccessMode":"STRICT","endpointConfiguration":{"types":["REGIONAL"]},"mutualTlsAuthentication":{"truststoreUri":"s3://x/ca.pem"}},
 {"domainName":"api-antiga.empresa.com.br","securityPolicy":"TLS_1_2","endpointConfiguration":{"types":["REGIONAL"]}}]},R)
put("apigateway.get_base_path_mappings",{"__by__":"domainName","api-legacy.empresa.com.br":{"items":[{"basePath":"(none)","restApiId":"a1b2","stage":"prod"}]},
  "partner.empresa.com.br":{"items":[{"basePath":"v1","restApiId":"p9q8","stage":"v1"}]},"__default__":{"items":[]}},R)
put("apigatewayv2.get_apis",{"Items":[
 {"ApiId":"h1","Name":"mobile-bff","ProtocolType":"HTTP","ApiEndpoint":"https://h1.execute-api.sa-east-1.amazonaws.com","CorsConfiguration":{"AllowOrigins":["*"],"AllowCredentials":True}},
 {"ApiId":"w1","Name":"chat","ProtocolType":"WEBSOCKET","ApiEndpoint":"wss://w1.execute-api.sa-east-1.amazonaws.com"}]},R)
put("apigatewayv2.get_stages",{"__by__":"ApiId","h1":{"Items":[{"StageName":"$default","AutoDeploy":True}]},"w1":{"Items":[{"StageName":"prod","AccessLogSettings":{"DestinationArn":"x"}}]}},R)
put("apigatewayv2.get_authorizers",{"__by__":"ApiId","h1":{"Items":[{"AuthorizerId":"j1","Name":"cognito-jwt","AuthorizerType":"JWT","IdentitySource":["$request.header.Authorization"]}]},"__default__":{"Items":[]}},R)
put("apigatewayv2.get_integrations",{"__by__":"ApiId","h1":{"Items":[
  {"IntegrationId":"i1","IntegrationType":"AWS_PROXY","IntegrationUri":"arn:aws:lambda:sa-east-1:111122223333:function:profile","TimeoutInMillis":30000},
  {"IntegrationId":"i2","IntegrationType":"AWS_PROXY","IntegrationSubtype":"SQS-SendMessage","TimeoutInMillis":30000},
  {"IntegrationId":"i3","IntegrationType":"HTTP_PROXY","ConnectionType":"INTERNET","IntegrationUri":"https://parceiro.example.com/api","TimeoutInMillis":15000}]},
 "w1":{"Items":[{"IntegrationId":"i4","IntegrationType":"AWS_PROXY","IntegrationUri":"arn:aws:apigateway:sa-east-1:lambda:path/2015-03-31/functions/arn:aws:lambda:sa-east-1:1:function:chat/invocations","TimeoutInMillis":29000}]}},R)
put("apigatewayv2.get_routes",{"__by__":"ApiId","h1":{"Items":[
  {"RouteKey":"GET /profile","AuthorizationType":"JWT","AuthorizerId":"j1","Target":"integrations/i1"},
  {"RouteKey":"POST /events","AuthorizationType":"NONE","Target":"integrations/i2"},
  {"RouteKey":"GET /legacy","AuthorizationType":"NONE","Target":"integrations/i3"}]},
 "w1":{"Items":[{"RouteKey":"$connect","AuthorizationType":"NONE","Target":"integrations/i4"},{"RouteKey":"$default","AuthorizationType":"NONE","Target":"integrations/i4"}]}},R)
put("apigatewayv2.get_domain_names",{"Items":[{"DomainName":"api-legacy.empresa.com.br","DomainNameConfigurations":[{"SecurityPolicy":"TLS_1_0","EndpointType":"REGIONAL"}]}]},R)
put("apigatewayv2.get_api_mappings",{"Items":[]},R)
# SQS/SNS
put("sqs.list_queues",{"QueueUrls":["https://sqs.sa-east-1.amazonaws.com/1/orders"]},R)
put("sqs.get_queue_attributes",{"Attributes":{"QueueArn":"arn:sqs:orders","SqsManagedSseEnabled":"false","Policy":json.dumps({"Statement":[{"Effect":"Allow","Principal":"*","Action":"sqs:SendMessage","Resource":"*"}]})}},R)
put("sns.list_topics",{"Topics":[{"TopicArn":"arn:aws:sns:sa-east-1:1:alerts"},{"TopicArn":"arn:aws:sns:sa-east-1:1:unused"}]},R)
put("sns.get_topic_attributes",{"Attributes":{"SubscriptionsConfirmed":"0"}},R)
put("sns.list_subscriptions",{"Subscriptions":[{"TopicArn":"arn:aws:sns:sa-east-1:1:alerts","Protocol":"http","Endpoint":"http://hooks.parceiro.com/sns?token=SECRETO"}]},R)
# KMS / Secrets
put("kms.list_keys",{"Keys":[{"KeyId":"k1"},{"KeyId":"k2"}]},R)
put("kms.describe_key",{"__by__":"KeyId","k1":{"KeyMetadata":{"KeyId":"k1","Arn":"arn:kms:k1","KeyManager":"CUSTOMER","KeyState":"Enabled","KeySpec":"SYMMETRIC_DEFAULT","Origin":"AWS_KMS"}},"k2":{"KeyMetadata":{"KeyId":"k2","Arn":"arn:kms:k2","KeyManager":"CUSTOMER","KeyState":"Enabled","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY","Origin":"AWS_KMS"}}},R)
put("kms.get_key_rotation_status",{"KeyRotationEnabled":False},R)
put("kms.get_key_policy",{"Policy":json.dumps({"Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::1:root"},"Action":"kms:*","Resource":"*"}]})},R)
put("kms.list_aliases",{"Aliases":[{"AliasName":"alias/app-data","TargetKeyId":"k1"},{"AliasName":"alias/code-signing","TargetKeyId":"k2"}]},R)
put("secretsmanager.list_secrets",{"SecretList":[{"Name":"prod/db","ARN":"arn:sm:prod/db","RotationEnabled":False,"LastAccessedDate":D(-3)+"T00:00:00Z"},{"Name":"old/api-key","ARN":"arn:sm:old","RotationEnabled":False,"LastAccessedDate":"2025-01-01T00:00:00Z"}]},R)
# CloudTrail / Config
put("cloudtrail.describe_trails",{"trailList":[{"Name":"main","TrailARN":f"arn:aws:cloudtrail:{R}:{A}:trail/main","HomeRegion":R,"IsMultiRegionTrail":False,"LogFileValidationEnabled":False}]},R)
put("cloudtrail.get_trail_status",{"IsLogging":True},R)
put("config.describe_configuration_recorders",{"ConfigurationRecorders":[{"name":"default"}]},R)
put("config.describe_configuration_recorder_status",{"ConfigurationRecordersStatus":[{"recording":True}]},R)
put("config.describe_compliance_by_config_rule",{"ComplianceByConfigRules":[{"ConfigRuleName":"restricted-ssh"}]},R)
put("config.get_compliance_details_by_config_rule",{"EvaluationResults":[{"EvaluationResultIdentifier":{"EvaluationResultQualifier":{"ConfigRuleName":"restricted-ssh","ResourceType":"AWS::EC2::SecurityGroup","ResourceId":"sg-web"}}}]},R)
put("config.get_discovered_resource_counts",{"resourceCounts":[{"resourceType":"AWS::EC2::Instance","count":3},{"resourceType":"AWS::StepFunctions::StateMachine","count":4},{"resourceType":"AWS::S3::Bucket","count":3}]},R)
# Security Hub
put("securityhub.describe_hub",{"HubArn":"arn:sh"},R)
put("securityhub.describe_hub",{"__error__":"InvalidAccessException"},U)
put("securityhub.get_enabled_standards",{"StandardsSubscriptions":[{"StandardsArn":"arn:aws:securityhub:sa-east-1::standards/aws-foundational-security-best-practices/v/1.0.0","StandardsStatus":"READY"}]},R)
put("securityhub.get_findings",{"Findings":[
 {"Id":"sh1","ProductName":"Security Hub","Title":"EC2.8 EC2 instances should use IMDSv2","Severity":{"Label":"HIGH"},"Compliance":{"SecurityControlId":"EC2.8"},"Resources":[{"Type":"AwsEc2Instance","Id":f"arn:aws:ec2:{R}:{A}:instance/i-0aaa111","Region":R}],"Remediation":{"Recommendation":{"Text":"Require IMDSv2","Url":"https://docs.aws.amazon.com/securityhub/latest/userguide/ec2-controls.html#ec2-8"}}},
 {"Id":"sh2","ProductName":"Security Hub","Title":"SSM.1 EC2 instances should be managed by Systems Manager","Severity":{"Label":"MEDIUM"},"Compliance":{"SecurityControlId":"SSM.1"},"Resources":[{"Type":"AwsEc2Instance","Id":f"arn:aws:ec2:{R}:{A}:instance/i-0aaa111","Region":R}],"Remediation":{"Recommendation":{"Text":"Install SSM agent"}}},
 {"Id":"sh3","ProductName":"Security Hub","Title":"StepFunctions.1 Step Functions state machines should have logging turned on","Severity":{"Label":"MEDIUM"},"Compliance":{"SecurityControlId":"StepFunctions.1"},"Resources":[{"Type":"AwsStepFunctionStateMachine","Id":f"arn:aws:states:{R}:{A}:stateMachine:pedidos","Region":R}]}]},R)
# GuardDuty
put("guardduty.list_detectors",{"DetectorIds":["d1"]},R)
put("guardduty.list_detectors",{"DetectorIds":[]},U)
put("guardduty.get_detector",{"Status":"ENABLED","Features":[{"Name":"S3_DATA_EVENTS","Status":"ENABLED"},{"Name":"RUNTIME_MONITORING","Status":"DISABLED"},{"Name":"EKS_AUDIT_LOGS","Status":"DISABLED"}]},R)
put("guardduty.list_findings",{"FindingIds":["g1"]},R)
put("guardduty.get_findings",{"Findings":[{"Id":"g1","Type":"UnauthorizedAccess:EC2/SSHBruteForce","Title":"Brute force SSH contra i-0aaa111","Description":"1.2.3.4 está fazendo brute force SSH.","Severity":5,"Resource":{"ResourceType":"Instance","InstanceDetails":{"InstanceId":"i-0aaa111"}},"Service":{"Count":4211}},
 {"Id":"g2","Type":"CryptoCurrency:EC2/BitcoinTool.B!DNS","Title":"Instância consultando domínio de mineração","Description":"i-0bbb222 consultou pool de mineração.","Severity":8,"Resource":{"ResourceType":"Instance","InstanceDetails":{"InstanceId":"i-0bbb222"}}}]},R)
# Inspector
put("inspector2.batch_get_account_status",{"accounts":[{"state":{"status":"ENABLED"},"resourceState":{"ec2":{"status":"ENABLED"},"ecr":{"status":"ENABLED"},"lambda":{"status":"DISABLED"}}}]},R)
put("inspector2.batch_get_account_status",{"accounts":[{"state":{"status":"DISABLED"}}]},U)
put("inspector2.list_findings",{"findings":[
 {"findingArn":"f1","type":"PACKAGE_VULNERABILITY","title":"CVE-2024-6387 - openssh","severity":"HIGH","inspectorScore":8.1,"exploitAvailable":"YES","fixAvailable":"YES","epss":{"score":0.6},"packageVulnerabilityDetails":{"vulnerabilityId":"CVE-2024-6387","vulnerablePackages":[{"name":"openssh-server","version":"1:7.6p1-4ubuntu0.7","fixedInVersion":"1:7.6p1-4ubuntu0.7+esm3"}]},"resources":[{"type":"AWS_EC2_INSTANCE","id":"i-0bbb222"}]},
 {"findingArn":"f2","type":"PACKAGE_VULNERABILITY","title":"CVE-2023-44487 - nghttp2","severity":"MEDIUM","packageVulnerabilityDetails":{"vulnerabilityId":"CVE-2023-44487"},"resources":[{"type":"AWS_ECR_CONTAINER_IMAGE","id":"arn:aws:ecr:sa-east-1:1:repository/api/sha256:abc"}]},
 {"findingArn":"f3","type":"PACKAGE_VULNERABILITY","title":"CVE-2024-3094 - xz","severity":"CRITICAL","exploitAvailable":"NO","fixAvailable":"YES","packageVulnerabilityDetails":{"vulnerabilityId":"CVE-2024-3094","vulnerablePackages":[{"name":"xz-utils","version":"5.6.0","fixedInVersion":"5.6.1"}]},"resources":[{"type":"AWS_ECR_CONTAINER_IMAGE","id":"arn:aws:ecr:sa-east-1:1:repository/api/sha256:abc"}]}]},R)
put("inspector2.list_coverage",{"coveredResources":[{"resourceType":"AWS_EC2_INSTANCE","resourceId":"i-0aaa111","scanStatus":{"statusCode":"INACTIVE","reason":"UNMANAGED_EC2_INSTANCE"}}]},R)
# Access Analyzer
put("accessanalyzer.list_analyzers",{"analyzers":[{"name":"acct","type":"ACCOUNT","status":"ACTIVE","arn":"arn:aa"}]},R)
put("accessanalyzer.list_findings",{"findings":[{"id":"aa1","resource":"arn:aws:s3:::empresa-site-assets","resourceType":"AWS::S3::Bucket","isPublic":True,"principal":{"AWS":"*"},"action":["s3:GetObject"]},{"id":"aa2","resource":"arn:aws:iam::1:role/vendor-monitoring","resourceType":"AWS::IAM::Role","isPublic":False,"principal":{"AWS":"999988887777"},"action":["sts:AssumeRole"]}]},R)
put("macie2.get_macie_session",{"__error__":"AccessDeniedException"})
put("detective.list_graphs",{"GraphList":[]})
# Backup / Dynamo / EFS / Logs
put("backup.list_backup_plans",{"BackupPlansList":[]},R)
put("backup.list_backup_vaults",{"BackupVaultList":[{"BackupVaultName":"Default","NumberOfRecoveryPoints":12,"Locked":False}]},R)
put("dynamodb.list_tables",{"TableNames":["pedidos"]},R)
put("dynamodb.describe_table",{"Table":{"TableName":"pedidos","TableArn":"arn:ddb:pedidos","DeletionProtectionEnabled":False}},R)
put("dynamodb.describe_continuous_backups",{"ContinuousBackupsDescription":{"PointInTimeRecoveryDescription":{"PointInTimeRecoveryStatus":"DISABLED"}}},R)
put("efs.describe_file_systems",{"FileSystems":[{"FileSystemId":"fs-1","FileSystemArn":"arn:efs:fs-1","Encrypted":False,"NumberOfMountTargets":1,"AvailabilityZoneName":"sa-east-1a"}]},R)
put("efs.describe_backup_policy",{"__error__":"PolicyNotFound"},R)
put("efs.describe_file_system_policy",{"__error__":"PolicyNotFound"},R)
put("logs.describe_log_groups",{"logGroups":[{"logGroupName":"/aws/lambda/thumb"},{"logGroupName":"/ecs/api","retentionInDays":30}]},R)
# misc
put("redshift.describe_clusters",{"Clusters":[]})
put("kafka.list_clusters_v2",{"ClusterInfoList":[{"ClusterName":"events","ClusterArn":"arn:msk:events","ClusterType":"PROVISIONED","Provisioned":{"CurrentBrokerSoftwareInfo":{"KafkaVersion":"2.8.1"},"EncryptionInfo":{"EncryptionInTransit":{"ClientBroker":"TLS_PLAINTEXT","InCluster":True}},"NumberOfBrokerNodes":2}}]},R)
put("kafka.get_compatible_kafka_versions",{"CompatibleKafkaVersions":[{"SourceVersion":"2.8.1","TargetVersions":["3.6.0","3.8.x"]}]},R)
put("mq.list_brokers",{"BrokerSummaries":[]})
put("glue.get_data_catalog_encryption_settings",{"DataCatalogEncryptionSettings":{"EncryptionAtRest":{"CatalogEncryptionMode":"DISABLED"},"ConnectionPasswordEncryption":{"ReturnConnectionPasswordEncrypted":False}}},R)
put("emr.get_block_public_access_configuration",{"BlockPublicAccessConfiguration":{"BlockPublicSecurityGroupRules":True}})
put("codebuild.list_projects",{"projects":["build-api"]},R)
put("codebuild.batch_get_projects",{"projects":[{"name":"build-api","environment":{"privilegedMode":True,"image":"aws/codebuild/standard:5.0","environmentVariables":[{"name":"NPM_TOKEN","type":"PLAINTEXT","value":"x"}]}}]},R)
put("cognito-idp.list_user_pools",{"UserPools":[{"Id":"p1","Name":"clientes"}]},R)
put("cognito-idp.describe_user_pool",{"UserPool":{"MfaConfiguration":"OFF"}},R)
put("elasticbeanstalk.describe_environments",{"Environments":[]})
put("autoscaling.describe_auto_scaling_groups",{"AutoScalingGroups":[{"AutoScalingGroupName":"asg-workers","AvailabilityZones":["sa-east-1a"],"LaunchConfigurationName":"lc-old","Instances":[]}]},R)
put("autoscaling.describe_launch_configurations",{"LaunchConfigurations":[{"LaunchConfigurationName":"lc-old","MetadataOptions":{"HttpTokens":"optional"}}]},R)
put("transfer.list_servers",{"Servers":[{"ServerId":"s-1"}]},R)
put("transfer.describe_server",{"Server":{"ServerId":"s-1","Arn":"arn:transfer:s-1","Protocols":["SFTP","FTP"],"SecurityPolicyName":"TransferSecurityPolicy-2018-11"}},R)
put("wellarchitected.list_workloads",{"WorkloadSummaries":[]})
put("resourcegroupstaggingapi.get_resources",{"ResourceTagMappingList":[{"ResourceARN":f"arn:aws:states:{R}:{A}:stateMachine:pedidos"},{"ResourceARN":f"arn:aws:ec2:{R}:{A}:instance/i-0aaa111"},{"ResourceARN":f"arn:aws:events:{R}:{A}:rule/x"},{"ResourceARN":f"arn:aws:appsync:{R}:{A}:apis/abc"}]},R)
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixture.json")
with open(out, "w") as fh:
    json.dump(F, fh, indent=0)
print(len(F), "respostas falsas gravadas em", out)
