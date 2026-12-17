#!/usr/bin/env python3
"""
collect.py - Coleta READ-ONLY de configuracao de seguranca de UMA conta AWS.

Etapa 1 da skill aws-security-audit. Nao faz nenhuma chamada de escrita.
Nao grava valores de variaveis de ambiente, parametros ou segredos (apenas nomes).

Uso:
  python3 collect.py --profile minha-conta --out ./audit-out
  python3 collect.py --profile prod --regions us-east-1,sa-east-1 --workers 12

Saida:
  <out>/<account_id>/<timestamp>/raw/<coletor>.json   ({regiao: dados})
  <out>/<account_id>/<timestamp>/meta.json            (conta, regioes, erros, cobertura)
"""
import argparse
import csv
import datetime as dt
import io
import json
import os
import re
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import ClientError, BotoCoreError, EndpointConnectionError
except ImportError:
    sys.exit("boto3 nao encontrado. Instale com: pip install boto3")

TOOL_VERSION = "6.0.0"
GLOBAL = "global"

# Codigos de erro que significam "servico nao habilitado/nao assinado" e nao falha de permissao
NOT_ENABLED_CODES = {
    "SubscriptionRequiredException", "InvalidAccessException", "OptInRequired",
    "BadRequestException", "ResourceNotFoundException", "NoSuchEntity",
    "UnrecognizedClientException", "InvalidClientTokenId", "AuthFailure",
}
ACCESS_DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                       "AuthorizationError", "Forbidden", "AccessDeniedFault"}

SECRET_HINTS = ("pass", "secret", "token", "key", "pwd", "credential", "auth", "private", "api_key", "apikey")


def jdefault(o):
    if isinstance(o, (dt.datetime, dt.date)):
        return o.isoformat()
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    if isinstance(o, set):
        return sorted(o)
    return str(o)


def dig(d, path, default=None):
    cur = d
    for p in path.split("."):
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        else:
            return default
    return cur


def chunks(lst, n):
    for i in range(0, len(lst), n):
        yield lst[i:i + n]


def env_names_only(variables):
    """Recebe dict de variaveis de ambiente e devolve apenas nomes (nunca valores)."""
    if not variables:
        return []
    return sorted(variables.keys()) if isinstance(variables, dict) else []


class Ctx:
    def __init__(self, session, account_id, max_items):
        self.session = session
        self.account_id = account_id
        self.max_items = max_items
        self.errors = []
        self.notes = []
        self._lock = threading.Lock()
        self._clients = {}
        self.cfg = Config(retries={"max_attempts": 10, "mode": "adaptive"},
                          read_timeout=60, connect_timeout=10,
                          user_agent_extra="aws-security-audit-skill/" + TOOL_VERSION)

    def client(self, svc, region):
        key = (svc, region)
        with self._lock:
            if key not in self._clients:
                self._clients[key] = self.session.client(svc, region_name=region, config=self.cfg)
            return self._clients[key]

    def err(self, svc, region, op, e):
        code, msg = "Exception", str(e)
        if isinstance(e, ClientError):
            code = e.response.get("Error", {}).get("Code", "ClientError")
            msg = e.response.get("Error", {}).get("Message", "")
        kind = "access_denied" if code in ACCESS_DENIED_CODES else (
            "not_enabled" if code in NOT_ENABLED_CODES else "error")
        with self._lock:
            self.errors.append({"service": svc, "region": region, "operation": op,
                                "code": code, "kind": kind, "message": msg[:300]})
        return code

    def call(self, c, op, region, ignore=(), **kw):
        """Chamada unica. Retorna dict ou None. Erros em `ignore` nao sao registrados."""
        svc = c.meta.service_model.service_name
        try:
            return getattr(c, op)(**kw)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code in ignore:
                return None
            self.err(svc, region, op, e)
            return None
        except (BotoCoreError, EndpointConnectionError) as e:
            self.err(svc, region, op, e)
            return None
        except Exception as e:  # noqa
            self.err(svc, region, op, e)
            return None

    def pages(self, c, op, key, region, limit=None, ignore=(), **kw):
        """Pagina automaticamente. `key` aceita caminho com ponto (ex.: DistributionList.Items)."""
        svc = c.meta.service_model.service_name
        limit = limit or self.max_items
        out = []
        try:
            if c.can_paginate(op):
                for page in c.get_paginator(op).paginate(**kw):
                    out.extend(dig(page, key, []) or [])
                    if len(out) >= limit:
                        self.note(f"{svc}:{op} em {region} truncado em {limit} itens")
                        break
            else:
                resp = getattr(c, op)(**kw)
                out.extend(dig(resp, key, []) or [])
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code not in ignore:
                self.err(svc, region, op, e)
        except (BotoCoreError, EndpointConnectionError) as e:
            self.err(svc, region, op, e)
        except Exception as e:  # noqa
            self.err(svc, region, op, e)
        return out[:limit]

    def note(self, msg):
        with self._lock:
            self.notes.append(msg)


# ---------------------------------------------------------------------------
# Coletores GLOBAIS (executados uma vez)
# ---------------------------------------------------------------------------

def c_iam(x: Ctx, region):
    c = x.client("iam", region)
    d = {}
    # Credential report
    for _ in range(30):
        r = x.call(c, "generate_credential_report", region)
        if r and r.get("State") == "COMPLETE":
            break
        time.sleep(2)
    rep = x.call(c, "get_credential_report", region)
    rows = []
    if rep and rep.get("Content"):
        content = rep["Content"]
        if isinstance(content, bytes):
            content = content.decode("utf-8")
        rows = list(csv.DictReader(io.StringIO(content)))
    d["credential_report"] = rows
    d["account_summary"] = (x.call(c, "get_account_summary", region) or {}).get("SummaryMap", {})
    pp = x.call(c, "get_account_password_policy", region, ignore=("NoSuchEntity",))
    d["password_policy"] = pp.get("PasswordPolicy") if pp else None
    d["aliases"] = x.pages(c, "list_account_aliases", "AccountAliases", region)
    auth = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    try:
        for page in c.get_paginator("get_account_authorization_details").paginate(
                Filter=["User", "Role", "Group", "LocalManagedPolicy"]):
            for k in auth:
                auth[k].extend(page.get(k, []))
    except ClientError as e:
        x.err("iam", region, "get_account_authorization_details", e)
    # reduz tamanho: so versao default das policies gerenciadas locais
    for p in auth["Policies"]:
        p["PolicyVersionList"] = [v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")]
    d["authorization"] = auth
    d["server_certificates"] = x.pages(c, "list_server_certificates", "ServerCertificateMetadataList", region)
    oidc = []
    for p in (x.call(c, "list_open_id_connect_providers", region) or {}).get("OpenIDConnectProviderList", []):
        det = x.call(c, "get_open_id_connect_provider", region, OpenIDConnectProviderArn=p["Arn"]) or {}
        oidc.append({"Arn": p["Arn"], "Url": det.get("Url"), "ClientIDList": det.get("ClientIDList", [])})
    d["oidc_providers"] = oidc
    d["saml_providers"] = (x.call(c, "list_saml_providers", region) or {}).get("SAMLProviderList", [])
    d["virtual_mfa_assigned"] = x.pages(c, "list_virtual_mfa_devices", "VirtualMFADevices", region,
                                        AssignmentStatus="Assigned")
    return d


def c_account(x: Ctx, region):
    d = {}
    acc = x.client("account", region)
    for t in ("SECURITY", "OPERATIONS", "BILLING"):
        r = x.call(acc, "get_alternate_contact", region, ignore=("ResourceNotFoundException",),
                   AlternateContactType=t)
        d[f"alternate_contact_{t.lower()}"] = bool(r and r.get("AlternateContact"))
    org = x.client("organizations", region)
    r = x.call(org, "describe_organization", region, ignore=("AWSOrganizationsNotInUseException",))
    d["organization"] = r.get("Organization") if r else None
    s3c = x.client("s3control", region)
    r = x.call(s3c, "get_public_access_block", region,
               ignore=("NoSuchPublicAccessBlockConfiguration",), AccountId=x.account_id)
    d["s3_account_public_access_block"] = r.get("PublicAccessBlockConfiguration") if r else None
    sh = x.client("shield", region)
    r = x.call(sh, "get_subscription_state", region)
    d["shield_advanced"] = r.get("SubscriptionState") if r else None
    return d


def c_s3(x: Ctx, region):
    c = x.client("s3", "us-east-1")
    buckets = (x.call(c, "list_buckets", region) or {}).get("Buckets", [])
    out = []

    def one(b):
        name = b["Name"]
        loc = x.call(c, "get_bucket_location", region, Bucket=name) or {}
        breg = loc.get("LocationConstraint") or "us-east-1"
        if breg == "EU":
            breg = "eu-west-1"
        bc = x.client("s3", breg)
        info = {"Name": name, "Region": breg, "CreationDate": b.get("CreationDate")}
        r = x.call(bc, "get_public_access_block", region, ignore=("NoSuchPublicAccessBlockConfiguration",), Bucket=name)
        info["PublicAccessBlock"] = r.get("PublicAccessBlockConfiguration") if r else None
        r = x.call(bc, "get_bucket_policy_status", region, ignore=("NoSuchBucketPolicy",), Bucket=name)
        info["PolicyIsPublic"] = dig(r, "PolicyStatus.IsPublic", False) if r else False
        r = x.call(bc, "get_bucket_policy", region, ignore=("NoSuchBucketPolicy",), Bucket=name)
        info["Policy"] = json.loads(r["Policy"]) if r and r.get("Policy") else None
        r = x.call(bc, "get_bucket_acl", region, Bucket=name) or {}
        info["AclGrants"] = [{"Grantee": g.get("Grantee", {}).get("URI") or g.get("Grantee", {}).get("ID"),
                              "Type": g.get("Grantee", {}).get("Type"), "Permission": g.get("Permission")}
                             for g in r.get("Grants", [])]
        r = x.call(bc, "get_bucket_encryption", region,
                   ignore=("ServerSideEncryptionConfigurationNotFoundError",), Bucket=name)
        info["Encryption"] = dig(r, "ServerSideEncryptionConfiguration.Rules", []) if r else []
        r = x.call(bc, "get_bucket_versioning", region, Bucket=name) or {}
        info["Versioning"] = r.get("Status", "Disabled")
        info["MFADelete"] = r.get("MFADelete", "Disabled")
        r = x.call(bc, "get_bucket_logging", region, Bucket=name) or {}
        info["Logging"] = bool(r.get("LoggingEnabled"))
        r = x.call(bc, "get_bucket_lifecycle_configuration", region,
                   ignore=("NoSuchLifecycleConfiguration",), Bucket=name)
        info["LifecycleRules"] = len(r.get("Rules", [])) if r else 0
        r = x.call(bc, "get_object_lock_configuration", region,
                   ignore=("ObjectLockConfigurationNotFoundError",), Bucket=name)
        info["ObjectLock"] = dig(r, "ObjectLockConfiguration.ObjectLockEnabled") if r else None
        r = x.call(bc, "get_bucket_ownership_controls", region,
                   ignore=("OwnershipControlsNotFoundError",), Bucket=name)
        info["Ownership"] = dig(r, "OwnershipControls.Rules", [{}])[0].get("ObjectOwnership") if r else None
        r = x.call(bc, "get_bucket_website", region, ignore=("NoSuchWebsiteConfiguration",), Bucket=name)
        info["Website"] = bool(r)
        r = x.call(bc, "get_bucket_replication", region,
                   ignore=("ReplicationConfigurationNotFoundError",), Bucket=name)
        info["Replication"] = bool(r)
        return info

    with ThreadPoolExecutor(max_workers=8) as ex:
        for f in as_completed([ex.submit(one, b) for b in buckets[: x.max_items]]):
            try:
                out.append(f.result())
            except Exception as e:  # noqa
                x.err("s3", region, "bucket_detail", e)
    return {"buckets": out}


def c_cloudfront(x: Ctx, region):
    c = x.client("cloudfront", "us-east-1")
    dists = x.pages(c, "list_distributions", "DistributionList.Items", region)
    out = []
    for d in dists:
        cfg = (x.call(c, "get_distribution_config", region, Id=d["Id"]) or {}).get("DistributionConfig", {})
        out.append({"Id": d["Id"], "ARN": d.get("ARN"), "DomainName": d.get("DomainName"),
                    "Status": d.get("Status"), "Enabled": cfg.get("Enabled", d.get("Enabled")),
                    "Aliases": dig(cfg, "Aliases.Items", []), "Logging": dig(cfg, "Logging.Enabled", False),
                    "ViewerCertificate": cfg.get("ViewerCertificate", {}),
                    "DefaultCacheBehavior": cfg.get("DefaultCacheBehavior", {}),
                    "CacheBehaviors": dig(cfg, "CacheBehaviors.Items", []),
                    "Origins": dig(cfg, "Origins.Items", []), "OriginGroups": dig(cfg, "OriginGroups.Quantity", 0),
                    "WebACLId": cfg.get("WebACLId"), "HttpVersion": cfg.get("HttpVersion"),
                    "Restrictions": cfg.get("Restrictions")})
    waf = x.client("wafv2", "us-east-1")
    acls = x.pages(waf, "list_web_acls", "WebACLs", region, Scope="CLOUDFRONT")
    return {"distributions": out, "cloudfront_web_acls": acls}


def c_route53(x: Ctx, region):
    c = x.client("route53", "us-east-1")
    zones = x.pages(c, "list_hosted_zones", "HostedZones", region)
    qlog = x.pages(c, "list_query_logging_configs", "QueryLoggingConfigs", region)
    qlog_ids = {q.get("HostedZoneId") for q in qlog}
    out = []
    for z in zones:
        zid = z["Id"].split("/")[-1]
        recs = x.pages(c, "list_resource_record_sets", "ResourceRecordSets", region, limit=5000, HostedZoneId=zid)
        dnssec = None
        if not dig(z, "Config.PrivateZone", False):
            r = x.call(c, "get_dnssec", region, HostedZoneId=zid)
            dnssec = dig(r, "Status.ServeSignature") if r else None
        out.append({"Id": zid, "Name": z["Name"], "Private": dig(z, "Config.PrivateZone", False),
                    "RecordCount": z.get("ResourceRecordSetCount"), "DNSSEC": dnssec,
                    "QueryLogging": zid in qlog_ids,
                    "Records": [{"Name": r["Name"], "Type": r["Type"],
                                 "Values": [v["Value"] for v in r.get("ResourceRecords", [])],
                                 "Alias": dig(r, "AliasTarget.DNSName")} for r in recs]})
    dom = x.client("route53domains", "us-east-1")
    domains = x.pages(dom, "list_domains", "Domains", region)
    return {"zones": out, "domains": domains}


def c_global_security_tools(x: Ctx, region):
    """Trusted Advisor + AWS Health (endpoints globais em us-east-1)."""
    d = {"trusted_advisor": {"available": False, "api": None, "recommendations": []}, "health": {"available": False, "events": []}}
    ta = x.client("trustedadvisor", "us-east-1")
    recs = x.pages(ta, "list_recommendations", "recommendationSummaries", region,
                   ignore=("AccessDeniedException", "SubscriptionRequiredException"))
    if recs:
        d["trusted_advisor"].update(available=True, api="trustedadvisor")
        for r in recs:
            if r.get("status") in ("warning", "error"):
                res = x.pages(ta, "list_recommendation_resources", "recommendationResourceSummaries", region,
                              limit=200, recommendationIdentifier=r["arn"])
                r["resources"] = [{"id": i.get("awsResourceId"), "region": i.get("regionCode"),
                                   "status": i.get("status"), "metadata": i.get("metadata")} for i in res]
                d["trusted_advisor"]["recommendations"].append(r)
    else:
        sup = x.client("support", "us-east-1")
        checks = (x.call(sup, "describe_trusted_advisor_checks", region,
                         ignore=("SubscriptionRequiredException",), language="en") or {}).get("checks", [])
        if checks:
            d["trusted_advisor"].update(available=True, api="support")
            for ch in checks:
                if ch.get("category") not in ("security", "fault_tolerance", "cost_optimizing", "service_limits"):
                    continue
                r = (x.call(sup, "describe_trusted_advisor_check_result", region,
                            checkId=ch["id"], language="en") or {}).get("result", {})
                if r.get("status") in ("warning", "error"):
                    d["trusted_advisor"]["recommendations"].append({
                        "name": ch["name"], "pillars": [ch["category"]], "status": r["status"],
                        "metadata_columns": ch.get("metadata", []),
                        "resources": [{"id": fr.get("resourceId"), "region": fr.get("region"),
                                       "status": fr.get("status"), "metadata": fr.get("metadata")}
                                      for fr in r.get("flaggedResources", [])[:200] if not fr.get("isSuppressed")]})
    h = x.client("health", "us-east-1")
    ev = x.pages(h, "describe_events", "events", region, ignore=("SubscriptionRequiredException",),
                 filter={"eventStatusCodes": ["open", "upcoming"]})
    if ev:
        d["health"] = {"available": True, "events": ev}
    return d


# ---------------------------------------------------------------------------
# Coletores REGIONAIS
# ---------------------------------------------------------------------------

def c_ec2(x: Ctx, region):
    c = x.client("ec2", region)
    d = {}
    res = x.pages(c, "describe_instances", "Reservations", region)
    d["instances"] = [i for r in res for i in r.get("Instances", [])]
    d["volumes"] = x.pages(c, "describe_volumes", "Volumes", region)
    d["snapshots"] = x.pages(c, "describe_snapshots", "Snapshots", region, OwnerIds=["self"])
    d["public_snapshots"] = [s["SnapshotId"] for s in x.pages(
        c, "describe_snapshots", "Snapshots", region, OwnerIds=["self"], RestorableByUserIds=["all"])]
    d["images"] = x.pages(c, "describe_images", "Images", region, Owners=["self"])
    d["addresses"] = (x.call(c, "describe_addresses", region) or {}).get("Addresses", [])
    d["security_groups"] = x.pages(c, "describe_security_groups", "SecurityGroups", region)
    enis = x.pages(c, "describe_network_interfaces", "NetworkInterfaces", region)
    d["network_interfaces"] = [{"Id": e.get("NetworkInterfaceId"), "Groups": [g["GroupId"] for g in e.get("Groups", [])],
                                "Type": e.get("InterfaceType"), "Description": e.get("Description"),
                                "PublicIp": dig(e, "Association.PublicIp"), "Status": e.get("Status"),
                                "RequesterId": e.get("RequesterId"), "AZ": e.get("AvailabilityZone"),
                                "VpcId": e.get("VpcId")} for e in enis]
    d["vpcs"] = x.pages(c, "describe_vpcs", "Vpcs", region)
    d["subnets"] = [{"SubnetId": s["SubnetId"], "AZ": s.get("AvailabilityZone"), "VpcId": s.get("VpcId"),
                     "MapPublicIpOnLaunch": s.get("MapPublicIpOnLaunch")}
                    for s in x.pages(c, "describe_subnets", "Subnets", region)]
    d["flow_logs"] = x.pages(c, "describe_flow_logs", "FlowLogs", region)
    d["ebs_encryption_by_default"] = (x.call(c, "get_ebs_encryption_by_default", region) or {}).get("EbsEncryptionByDefault")
    r = x.call(c, "get_image_block_public_access_state", region)
    d["image_block_public_access"] = r.get("ImageBlockPublicAccessState") if r else None
    r = x.call(c, "get_snapshot_block_public_access_state", region)
    d["snapshot_block_public_access"] = r.get("State") if r else None
    d["vpn_connections"] = (x.call(c, "describe_vpn_connections", region) or {}).get("VpnConnections", [])
    d["nat_gateways"] = x.pages(c, "describe_nat_gateways", "NatGateways", region)
    d["vpc_endpoints"] = [{"Id": e.get("VpcEndpointId"), "Service": e.get("ServiceName"), "VpcId": e.get("VpcId"),
                           "Type": e.get("VpcEndpointType")}
                          for e in x.pages(c, "describe_vpc_endpoints", "VpcEndpoints", region)]
    lts = x.pages(c, "describe_launch_templates", "LaunchTemplates", region)
    ltv = []
    for chunk in chunks([l["LaunchTemplateId"] for l in lts], 1):
        r = x.call(c, "describe_launch_template_versions", region, LaunchTemplateId=chunk[0], Versions=["$Default"])
        for v in (r or {}).get("LaunchTemplateVersions", []):
            ltd = v.get("LaunchTemplateData", {})
            ltv.append({"LaunchTemplateId": v.get("LaunchTemplateId"), "Name": v.get("LaunchTemplateName"),
                        "HttpTokens": dig(ltd, "MetadataOptions.HttpTokens"), "ImageId": ltd.get("ImageId")})
    d["launch_templates"] = ltv
    return d


def c_ssm(x: Ctx, region):
    c = x.client("ssm", region)
    d = {}
    d["managed_instances"] = x.pages(c, "describe_instance_information", "InstanceInformationList", region)
    d["patch_compliance"] = x.pages(c, "list_resource_compliance_summaries", "ResourceComplianceSummaryItems", region,
                                    Filters=[{"Key": "ComplianceType", "Values": ["Patch"], "Type": "EQUAL"}])
    params = x.pages(c, "describe_parameters", "Parameters", region)
    d["parameters"] = [{"Name": p["Name"], "Type": p.get("Type"), "LastModifiedDate": p.get("LastModifiedDate")}
                       for p in params]
    r = x.call(c, "get_service_setting", region, SettingId="/ssm/documents/console/public-sharing-permission")
    d["public_doc_sharing"] = dig(r, "ServiceSetting.SettingValue") if r else None
    return d


def c_elb(x: Ctx, region):
    c = x.client("elbv2", region)
    d = {"load_balancers": [], "target_groups": [], "classic": []}
    lbs = x.pages(c, "describe_load_balancers", "LoadBalancers", region)
    waf = x.client("wafv2", region)
    acls = x.pages(waf, "list_web_acls", "WebACLs", region, Scope="REGIONAL")
    protected = {}
    for a in acls:
        for rt in ("APPLICATION_LOAD_BALANCER", "API_GATEWAY", "APPSYNC", "COGNITO_USER_POOL"):
            r = x.call(waf, "list_resources_for_web_acl", region, WebACLArn=a["ARN"], ResourceType=rt)
            for arn in (r or {}).get("ResourceArns", []):
                protected[arn] = a["Name"]
    for lb in lbs:
        arn = lb["LoadBalancerArn"]
        listeners = x.pages(c, "describe_listeners", "Listeners", region, LoadBalancerArn=arn)
        for li in listeners:
            if li.get("Protocol") == "HTTP":
                li["Rules"] = [{"Actions": r.get("Actions"), "IsDefault": r.get("IsDefault")}
                               for r in x.pages(c, "describe_rules", "Rules", region, ListenerArn=li["ListenerArn"])]
        attrs = {a["Key"]: a["Value"] for a in
                 (x.call(c, "describe_load_balancer_attributes", region, LoadBalancerArn=arn) or {}).get("Attributes", [])}
        d["load_balancers"].append({**lb, "Listeners": listeners, "Attributes": attrs,
                                    "WebACL": protected.get(arn)})
    for tg in x.pages(c, "describe_target_groups", "TargetGroups", region):
        th = (x.call(c, "describe_target_health", region, TargetGroupArn=tg["TargetGroupArn"]) or {}).get(
            "TargetHealthDescriptions", [])
        tg["Targets"] = [{"Id": dig(t, "Target.Id"), "State": dig(t, "TargetHealth.State")} for t in th]
        d["target_groups"].append(tg)
    elb = x.client("elb", region)
    d["classic"] = x.pages(elb, "describe_load_balancers", "LoadBalancerDescriptions", region)
    d["web_acls"] = [{"Name": a["Name"], "ARN": a["ARN"],
                      "Resources": [k for k, v in protected.items() if v == a["Name"]]} for a in acls]
    return d


def c_acm(x: Ctx, region):
    c = x.client("acm", region)
    certs = x.pages(c, "list_certificates", "CertificateSummaryList", region,
                    Includes={"keyTypes": ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096",
                                           "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]})
    out = []
    for s in certs:
        r = (x.call(c, "describe_certificate", region, CertificateArn=s["CertificateArn"]) or {}).get("Certificate", {})
        out.append({k: r.get(k) for k in ("CertificateArn", "DomainName", "SubjectAlternativeNames", "Status",
                                          "Type", "NotAfter", "NotBefore", "InUseBy", "KeyAlgorithm",
                                          "SignatureAlgorithm", "RenewalEligibility", "FailureReason")})
    return {"certificates": out}


def c_rds(x: Ctx, region):
    c = x.client("rds", region)
    d = {}
    d["instances"] = x.pages(c, "describe_db_instances", "DBInstances", region)
    d["clusters"] = x.pages(c, "describe_db_clusters", "DBClusters", region)
    snaps = x.pages(c, "describe_db_snapshots", "DBSnapshots", region, SnapshotType="manual")
    for s in snaps[:500]:
        r = x.call(c, "describe_db_snapshot_attributes", region, DBSnapshotIdentifier=s["DBSnapshotIdentifier"])
        attrs = dig(r or {}, "DBSnapshotAttributesResult.DBSnapshotAttributes", [])
        s["RestoreShared"] = next((a.get("AttributeValues", []) for a in attrs if a.get("AttributeName") == "restore"), [])
    d["snapshots"] = [{k: s.get(k) for k in ("DBSnapshotIdentifier", "DBSnapshotArn", "SnapshotCreateTime", "Encrypted",
                                            "Engine", "EngineVersion", "DBInstanceIdentifier", "AllocatedStorage",
                                            "RestoreShared")} for s in snaps]
    csnaps = x.pages(c, "describe_db_cluster_snapshots", "DBClusterSnapshots", region, SnapshotType="manual")
    for s in csnaps[:500]:
        r = x.call(c, "describe_db_cluster_snapshot_attributes", region,
                   DBClusterSnapshotIdentifier=s["DBClusterSnapshotIdentifier"])
        attrs = dig(r or {}, "DBClusterSnapshotAttributesResult.DBClusterSnapshotAttributes", [])
        s["RestoreShared"] = next((a.get("AttributeValues", []) for a in attrs if a.get("AttributeName") == "restore"), [])
    d["cluster_snapshots"] = [{k: s.get(k) for k in ("DBClusterSnapshotIdentifier", "DBClusterSnapshotArn",
                                                    "SnapshotCreateTime", "StorageEncrypted", "Engine",
                                                    "EngineVersion", "DBClusterIdentifier", "RestoreShared")}
                              for s in csnaps]
    # Parametros relevantes de TLS/auditoria nos parameter groups em uso
    wanted = {"rds.force_ssl", "require_secure_transport", "ssl", "tls_version", "ssl_min_protocol_version",
              "tls", "audit_logs", "log_connections", "rds.rds_superuser_reserved_connections"}
    pgs = {pg["DBParameterGroupName"] for i in d["instances"] for pg in i.get("DBParameterGroups", [])}
    cpgs = {cl.get("DBClusterParameterGroup") for cl in d["clusters"] if cl.get("DBClusterParameterGroup")}
    params = {}
    for g in pgs:
        ps = x.pages(c, "describe_db_parameters", "Parameters", region, limit=5000, DBParameterGroupName=g)
        params[g] = {p["ParameterName"]: p.get("ParameterValue") for p in ps if p["ParameterName"] in wanted}
    cparams = {}
    for g in cpgs:
        ps = x.pages(c, "describe_db_cluster_parameters", "Parameters", region, limit=5000, DBClusterParameterGroupName=g)
        cparams[g] = {p["ParameterName"]: p.get("ParameterValue") for p in ps if p["ParameterName"] in wanted}
    d["parameter_groups"] = params
    d["cluster_parameter_groups"] = cparams
    # Versoes disponiveis / alvos de upgrade para as engines em uso
    used = {(i["Engine"], i["EngineVersion"]) for i in d["instances"]} | \
           {(cl["Engine"], cl["EngineVersion"]) for cl in d["clusters"]}
    versions = {}
    for eng, ver in used:
        r = x.call(c, "describe_db_engine_versions", region, Engine=eng, EngineVersion=ver, IncludeAll=True)
        ev = (r or {}).get("DBEngineVersions", [])
        if ev:
            e0 = ev[0]
            versions[f"{eng}|{ver}"] = {"Status": e0.get("Status"),
                                        "ValidUpgradeTarget": [{"EngineVersion": t.get("EngineVersion"),
                                                                "IsMajorVersionUpgrade": t.get("IsMajorVersionUpgrade")}
                                                               for t in e0.get("ValidUpgradeTarget", [])]}
    d["engine_versions"] = versions
    majors = {}
    for eng in {e for e, _ in used}:
        r = x.call(c, "describe_db_major_engine_versions", region, ignore=("InvalidParameterValue",), Engine=eng)
        if r:
            majors[eng] = r.get("DBMajorEngineVersions", [])
    d["major_engine_lifecycles"] = majors
    d["certificates"] = (x.call(c, "describe_certificates", region) or {}).get("Certificates", [])
    d["pending_maintenance"] = x.pages(c, "describe_pending_maintenance_actions", "PendingMaintenanceActions", region)
    d["proxies"] = [{"DBProxyName": p.get("DBProxyName"), "RequireTLS": p.get("RequireTLS"), "EngineFamily": p.get("EngineFamily")}
                    for p in x.pages(c, "describe_db_proxies", "DBProxies", region)]
    return d


def c_elasticache(x: Ctx, region):
    c = x.client("elasticache", region)
    d = {}
    d["replication_groups"] = x.pages(c, "describe_replication_groups", "ReplicationGroups", region)
    d["clusters"] = x.pages(c, "describe_cache_clusters", "CacheClusters", region)
    d["serverless"] = x.pages(c, "describe_serverless_caches", "ServerlessCaches", region)
    d["snapshots"] = [{"SnapshotName": s.get("SnapshotName"), "SnapshotSource": s.get("SnapshotSource"),
                       "CreateTime": dig((s.get("NodeSnapshots") or [{}])[0], "SnapshotCreateTime"),
                       "Engine": s.get("Engine")}
                      for s in x.pages(c, "describe_snapshots", "Snapshots", region, SnapshotSource="user")]
    latest = {}
    for eng in {cl.get("Engine") for cl in d["clusters"] if cl.get("Engine")}:
        vs = x.pages(c, "describe_cache_engine_versions", "CacheEngineVersions", region, Engine=eng)
        latest[eng] = sorted({v["EngineVersion"] for v in vs})
    d["engine_versions"] = latest
    d["update_actions"] = x.pages(c, "describe_update_actions", "UpdateActions", region,
                                  ServiceUpdateStatus=["available"],
                                  UpdateActionStatus=["not-applied", "waiting-to-start", "stopped"])
    return d


def c_opensearch(x: Ctx, region):
    c = x.client("opensearch", region)
    names = [n["DomainName"] for n in (x.call(c, "list_domain_names", region) or {}).get("DomainNames", [])]
    doms = []
    for ch in chunks(names, 5):
        r = x.call(c, "describe_domains", region, DomainNames=ch)
        doms.extend((r or {}).get("DomainStatusList", []))
    for dm in doms:
        r = x.call(c, "get_compatible_versions", region, DomainName=dm["DomainName"])
        dm["CompatibleVersions"] = (r or {}).get("CompatibleVersions", [])
        if isinstance(dm.get("AccessPolicies"), str) and dm["AccessPolicies"]:
            try:
                dm["AccessPolicies"] = json.loads(dm["AccessPolicies"])
            except ValueError:
                pass
    return {"domains": doms}


def c_eks(x: Ctx, region):
    c = x.client("eks", region)
    names = x.pages(c, "list_clusters", "clusters", region)
    out = []
    addon_latest_cache = {}
    for n in names:
        cl = (x.call(c, "describe_cluster", region, name=n) or {}).get("cluster", {})
        if not cl:
            continue
        cl.pop("certificateAuthority", None)
        ngs = []
        for ng in x.pages(c, "list_nodegroups", "nodegroups", region, clusterName=n):
            nd = (x.call(c, "describe_nodegroup", region, clusterName=n, nodegroupName=ng) or {}).get("nodegroup", {})
            ngs.append({k: nd.get(k) for k in ("nodegroupName", "version", "releaseVersion", "amiType", "status",
                                               "remoteAccess", "scalingConfig", "subnets", "health", "capacityType",
                                               "launchTemplate", "instanceTypes")})
        addons = []
        for a in x.pages(c, "list_addons", "addons", region, clusterName=n):
            ad = (x.call(c, "describe_addon", region, clusterName=n, addonName=a) or {}).get("addon", {})
            key = (a, cl.get("version"))
            if key not in addon_latest_cache:
                av = x.pages(c, "describe_addon_versions", "addons", region, addonName=a,
                             kubernetesVersion=cl.get("version"))
                vers = [v.get("addonVersion") for ad2 in av for v in ad2.get("addonVersions", [])]
                default = [v.get("addonVersion") for ad2 in av for v in ad2.get("addonVersions", [])
                           if any(cc.get("defaultVersion") for cc in v.get("compatibilities", []))]
                addon_latest_cache[key] = {"all": vers, "default": default[:1]}
            addons.append({"name": a, "version": ad.get("addonVersion"), "status": ad.get("status"),
                           "health": ad.get("health"), "available": addon_latest_cache[key]})
        insights = x.pages(c, "list_insights", "insights", region, ignore=("InvalidRequestException",), clusterName=n)
        fargate = x.pages(c, "list_fargate_profiles", "fargateProfileNames", region, clusterName=n)
        out.append({"cluster": cl, "nodegroups": ngs, "addons": addons, "insights": insights,
                    "fargate_profiles": fargate})
    vers = {}
    if out:
        r = x.call(c, "describe_cluster_versions", region, ignore=("InvalidParameterException",))
        for v in (r or {}).get("clusterVersions", []):
            vers[v.get("clusterVersion")] = v
    return {"clusters": out, "cluster_versions": vers}


def c_ecs(x: Ctx, region):
    c = x.client("ecs", region)
    arns = x.pages(c, "list_clusters", "clusterArns", region)
    clusters = []
    for ch in chunks(arns, 100):
        r = x.call(c, "describe_clusters", region, clusters=ch, include=["SETTINGS", "CONFIGURATIONS"])
        clusters.extend((r or {}).get("clusters", []))
    services, tds, cis = [], {}, []
    for cl in clusters:
        sarns = x.pages(c, "list_services", "serviceArns", region, cluster=cl["clusterArn"])
        for ch in chunks(sarns, 10):
            r = x.call(c, "describe_services", region, cluster=cl["clusterArn"], services=ch)
            for s in (r or {}).get("services", []):
                s.pop("events", None)
                s.pop("deployments", None)
                s["clusterName"] = cl.get("clusterName")
                services.append(s)
        ciarns = x.pages(c, "list_container_instances", "containerInstanceArns", region, cluster=cl["clusterArn"])
        for ch in chunks(ciarns, 100):
            r = x.call(c, "describe_container_instances", region, cluster=cl["clusterArn"], containerInstances=ch)
            for ci in (r or {}).get("containerInstances", []):
                cis.append({"cluster": cl.get("clusterName"), "ec2InstanceId": ci.get("ec2InstanceId"),
                            "versionInfo": ci.get("versionInfo"), "agentConnected": ci.get("agentConnected"),
                            "status": ci.get("status")})
    for s in services:
        td = s.get("taskDefinition")
        if td and td not in tds:
            r = (x.call(c, "describe_task_definition", region, taskDefinition=td) or {}).get("taskDefinition", {})
            for cd in r.get("containerDefinitions", []):
                cd["environment"] = [e.get("name") for e in cd.get("environment", [])]  # somente nomes
                cd.pop("command", None)
                cd.pop("entryPoint", None)
            tds[td] = r
    active_tds = x.pages(c, "list_task_definitions", "taskDefinitionArns", region, limit=20000, status="ACTIVE")
    return {"clusters": clusters, "services": services, "task_definitions": tds,
            "container_instances": cis, "active_task_definition_count": len(active_tds)}


def c_ecr(x: Ctx, region):
    c = x.client("ecr", region)
    repos = x.pages(c, "describe_repositories", "repositories", region)
    for r in repos:
        p = x.call(c, "get_repository_policy", region, ignore=("RepositoryPolicyNotFoundException",),
                   repositoryName=r["repositoryName"])
        r["policy"] = json.loads(p["policyText"]) if p and p.get("policyText") else None
        lp = x.call(c, "get_lifecycle_policy", region, ignore=("LifecyclePolicyNotFoundException",),
                    repositoryName=r["repositoryName"])
        r["hasLifecyclePolicy"] = bool(lp)
    sc = x.call(c, "get_registry_scanning_configuration", region)
    return {"repositories": repos, "registry_scanning": (sc or {}).get("scanningConfiguration")}


def c_lambda(x: Ctx, region):
    c = x.client("lambda", region)
    fns = x.pages(c, "list_functions", "Functions", region)
    out = []
    for f in fns:
        env_names = env_names_only(dig(f, "Environment.Variables", {}))
        item = {k: f.get(k) for k in ("FunctionName", "FunctionArn", "Runtime", "Role", "LastModified", "KMSKeyArn",
                                      "VpcConfig", "DeadLetterConfig", "TracingConfig", "PackageType", "Architectures",
                                      "Layers", "State", "CodeSize", "Timeout", "MemorySize")}
        item["EnvVarNames"] = env_names
        urls = (x.call(c, "list_function_url_configs", region, FunctionName=f["FunctionName"]) or {}).get(
            "FunctionUrlConfigs", [])
        item["FunctionUrls"] = [{"AuthType": u.get("AuthType"), "Url": u.get("FunctionUrl")} for u in urls]
        pol = x.call(c, "get_policy", region, ignore=("ResourceNotFoundException",), FunctionName=f["FunctionName"])
        item["Policy"] = json.loads(pol["Policy"]) if pol and pol.get("Policy") else None
        out.append(item)
    return {"functions": out}


def _uri_safe(u):
    """Remove query string e credenciais de URIs de integracao (podem conter tokens)."""
    if not u or not isinstance(u, str):
        return u
    u = u.split("?")[0]
    return re.sub(r"//[^/@]+@", "//***@", u)


def c_apigateway(x: Ctx, region):
    """REST (v1) e HTTP/WebSocket (v2): endpoints, integracoes, timeouts, authorizers, header Authorization,
    WAF, TLS (API e custom domain), custom domains/base path mappings, deploy e exposicao."""
    c = x.client("apigateway", region)
    apis = x.pages(c, "get_rest_apis", "items", region)
    rest = []
    for a in apis:
        aid = a["id"]
        stages = (x.call(c, "get_stages", region, restApiId=aid) or {}).get("item", [])
        auths = {z.get("id"): {"name": z.get("name"), "type": z.get("type"), "identitySource": z.get("identitySource"),
                               "providers": len(z.get("providerARNs") or [])}
                 for z in x.pages(c, "get_authorizers", "items", region, restApiId=aid)}
        res = x.pages(c, "get_resources", "items", region, limit=3000, restApiId=aid, embed=["methods"])
        endpoints = []
        for r in res:
            for m, md in (r.get("resourceMethods") or {}).items():
                integ = md.get("methodIntegration")
                if integ is None and len(endpoints) < 2000:
                    integ = x.call(c, "get_integration", region, ignore=("NotFoundException",),
                                   restApiId=aid, resourceId=r["id"], httpMethod=m)
                integ = integ or {}
                reqp = md.get("requestParameters") or {}
                hdr = next((k for k in reqp if k.lower() == "method.request.header.authorization"), None)
                endpoints.append({"path": r.get("path"), "method": m,
                                  "authorizationType": md.get("authorizationType"),
                                  "authorizer": auths.get(md.get("authorizerId")),
                                  "apiKeyRequired": md.get("apiKeyRequired"),
                                  "authHeaderParam": None if hdr is None else bool(reqp.get(hdr)),
                                  "integrationType": integ.get("type"), "connectionType": integ.get("connectionType"),
                                  "integrationUri": _uri_safe(integ.get("uri")),
                                  "integrationHttpMethod": integ.get("httpMethod"),
                                  "timeoutMs": integ.get("timeoutInMillis")})
        deployments = x.pages(c, "get_deployments", "items", region, restApiId=aid)
        rest.append({"id": aid, "name": a.get("name"), "endpointTypes": dig(a, "endpointConfiguration.types", []),
                     "vpcEndpointIds": dig(a, "endpointConfiguration.vpcEndpointIds", []),
                     "policy": a.get("policy"), "disableExecuteApiEndpoint": a.get("disableExecuteApiEndpoint"),
                     "securityPolicy": a.get("securityPolicy"), "endpointAccessMode": a.get("endpointAccessMode"),
                     "apiKeySource": a.get("apiKeySource"), "createdDate": a.get("createdDate"),
                     "deployments": len(deployments),
                     "stages": [{"stageName": s.get("stageName"), "deploymentId": s.get("deploymentId"),
                                 "accessLog": bool(s.get("accessLogSettings")),
                                 "webAclArn": s.get("webAclArn"), "clientCertificateId": s.get("clientCertificateId"),
                                 "tracingEnabled": s.get("tracingEnabled"), "cacheClusterEnabled": s.get("cacheClusterEnabled"),
                                 "methodSettings": s.get("methodSettings")} for s in stages],
                     "endpoints": endpoints})
    domains = []
    for d in x.pages(c, "get_domain_names", "items", region):
        maps = x.pages(c, "get_base_path_mappings", "items", region, ignore=("NotFoundException",),
                       domainName=d.get("domainName"))
        domains.append({"domainName": d.get("domainName"), "securityPolicy": d.get("securityPolicy"),
                        "endpointAccessMode": d.get("endpointAccessMode"),
                        "endpointTypes": dig(d, "endpointConfiguration.types", []),
                        "status": d.get("domainNameStatus"),
                        "target": d.get("regionalDomainName") or d.get("distributionDomainName"),
                        "certificateArn": d.get("regionalCertificateArn") or d.get("certificateArn"),
                        "mtls": bool(dig(d, "mutualTlsAuthentication.truststoreUri")),
                        "mappings": [{"apiId": m.get("restApiId"), "stage": m.get("stage"), "basePath": m.get("basePath")}
                                     for m in maps]})
    c2 = x.client("apigatewayv2", region)
    v2 = []
    for a in x.pages(c2, "get_apis", "Items", region):
        aid = a["ApiId"]
        stages = x.pages(c2, "get_stages", "Items", region, ApiId=aid)
        routes = x.pages(c2, "get_routes", "Items", region, ApiId=aid)
        integs = {i.get("IntegrationId"): i for i in x.pages(c2, "get_integrations", "Items", region, ApiId=aid)}
        auths = {z.get("AuthorizerId"): {"name": z.get("Name"), "type": z.get("AuthorizerType"),
                                         "identitySource": z.get("IdentitySource")}
                 for z in x.pages(c2, "get_authorizers", "Items", region, ApiId=aid)}
        endpoints = []
        for r in routes:
            tgt = (r.get("Target") or "").split("/")[-1]
            ig = integs.get(tgt) or {}
            rp = r.get("RequestParameters") or {}
            hdr = next((k for k in rp if k.lower() == "route.request.header.authorization"), None)
            endpoints.append({"path": r.get("RouteKey"), "method": (r.get("RouteKey") or " ").split(" ")[0],
                              "authorizationType": r.get("AuthorizationType"),
                              "authorizer": auths.get(r.get("AuthorizerId")),
                              "apiKeyRequired": r.get("ApiKeyRequired"),
                              "authHeaderParam": None if hdr is None else bool(dig(rp, hdr + ".Required", False)),
                              "integrationType": ig.get("IntegrationType"), "integrationSubtype": ig.get("IntegrationSubtype"),
                              "connectionType": ig.get("ConnectionType"), "integrationUri": _uri_safe(ig.get("IntegrationUri")),
                              "timeoutMs": ig.get("TimeoutInMillis")})
        v2.append({"ApiId": aid, "Name": a.get("Name"), "ProtocolType": a.get("ProtocolType"),
                   "ApiEndpoint": a.get("ApiEndpoint"), "DisableExecuteApiEndpoint": a.get("DisableExecuteApiEndpoint"),
                   "CorsAllowOrigins": dig(a, "CorsConfiguration.AllowOrigins"),
                   "CorsAllowCredentials": dig(a, "CorsConfiguration.AllowCredentials"),
                   "Stages": [{"StageName": s.get("StageName"), "AccessLog": bool(s.get("AccessLogSettings")),
                               "DeploymentId": s.get("DeploymentId"), "AutoDeploy": s.get("AutoDeploy"),
                               "Throttling": dig(s, "DefaultRouteSettings.ThrottlingRateLimit")} for s in stages],
                   "Endpoints": endpoints})
    d2 = []
    for d in x.pages(c2, "get_domain_names", "Items", region):
        maps = x.pages(c2, "get_api_mappings", "Items", region, DomainName=d.get("DomainName"))
        d2.append({"DomainName": d.get("DomainName"),
                   "SecurityPolicies": [cfg.get("SecurityPolicy") for cfg in d.get("DomainNameConfigurations", [])],
                   "EndpointTypes": [cfg.get("EndpointType") for cfg in d.get("DomainNameConfigurations", [])],
                   "Target": next((cfg.get("ApiGatewayDomainName") for cfg in d.get("DomainNameConfigurations", [])), None),
                   "Mtls": bool(dig(d, "MutualTlsAuthentication.TruststoreUri")),
                   "Mappings": [{"apiId": m.get("ApiId"), "stage": m.get("Stage"), "basePath": m.get("ApiMappingKey")}
                                for m in maps]})
    return {"rest_apis": rest, "domains": domains, "http_apis": v2, "v2_domains": d2}


def c_sqs(x: Ctx, region):
    c = x.client("sqs", region)
    urls = x.pages(c, "list_queues", "QueueUrls", region)
    out = []
    for u in urls:
        a = (x.call(c, "get_queue_attributes", region, QueueUrl=u, AttributeNames=["All"]) or {}).get("Attributes", {})
        pol = a.get("Policy")
        out.append({"QueueUrl": u, "QueueArn": a.get("QueueArn"), "KmsMasterKeyId": a.get("KmsMasterKeyId"),
                    "SqsManagedSseEnabled": a.get("SqsManagedSseEnabled"),
                    "Policy": json.loads(pol) if pol else None, "RedrivePolicy": a.get("RedrivePolicy"),
                    "Messages": a.get("ApproximateNumberOfMessages")})
    return {"queues": out}


def c_sns(x: Ctx, region):
    c = x.client("sns", region)
    topics = x.pages(c, "list_topics", "Topics", region)
    subs = x.pages(c, "list_subscriptions", "Subscriptions", region)
    out = []
    for t in topics:
        a = (x.call(c, "get_topic_attributes", region, TopicArn=t["TopicArn"]) or {}).get("Attributes", {})
        out.append({"TopicArn": t["TopicArn"], "KmsMasterKeyId": a.get("KmsMasterKeyId"),
                    "Policy": json.loads(a["Policy"]) if a.get("Policy") else None,
                    "SubscriptionsConfirmed": a.get("SubscriptionsConfirmed")})
    sub_out = []
    for s in subs:
        ep = s.get("Endpoint") or ""
        if s.get("Protocol") in ("http", "https"):
            ep = ep.split("?")[0]  # nunca guardar query string (pode ter token)
        sub_out.append({"TopicArn": s.get("TopicArn"), "Protocol": s.get("Protocol"), "Endpoint": ep})
    return {"topics": out, "subscriptions": sub_out}


def c_kms(x: Ctx, region):
    c = x.client("kms", region)
    keys = x.pages(c, "list_keys", "Keys", region)
    aliases = x.pages(c, "list_aliases", "Aliases", region)
    out = []
    for k in keys:
        md = (x.call(c, "describe_key", region, KeyId=k["KeyId"]) or {}).get("KeyMetadata", {})
        if md.get("KeyManager") != "CUSTOMER":
            continue
        item = {k2: md.get(k2) for k2 in ("KeyId", "Arn", "KeyState", "KeySpec", "KeyUsage", "Origin",
                                          "MultiRegion", "CreationDate", "DeletionDate")}
        if md.get("KeySpec") == "SYMMETRIC_DEFAULT" and md.get("KeyState") == "Enabled":
            r = x.call(c, "get_key_rotation_status", region, KeyId=k["KeyId"])
            item["RotationEnabled"] = (r or {}).get("KeyRotationEnabled")
        p = x.call(c, "get_key_policy", region, KeyId=k["KeyId"], PolicyName="default")
        item["Policy"] = json.loads(p["Policy"]) if p and p.get("Policy") else None
        item["Aliases"] = [a["AliasName"] for a in aliases if a.get("TargetKeyId") == k["KeyId"]]
        out.append(item)
    return {"keys": out}


def c_secrets(x: Ctx, region):
    c = x.client("secretsmanager", region)
    s = x.pages(c, "list_secrets", "SecretList", region)
    return {"secrets": [{k: i.get(k) for k in ("Name", "ARN", "RotationEnabled", "LastRotatedDate",
                                               "LastAccessedDate", "KmsKeyId", "CreatedDate")} for i in s]}


def c_cloudtrail(x: Ctx, region):
    c = x.client("cloudtrail", region)
    trails = (x.call(c, "describe_trails", region, includeShadowTrails=True) or {}).get("trailList", [])
    for t in trails:
        # status/seletores so na regiao "home" da trilha e se a trilha pertence a esta conta
        if t.get("HomeRegion") != region or f":{x.account_id}:" not in t.get("TrailARN", ""):
            t["Shadow"] = True
            continue
        st = x.call(c, "get_trail_status", region, Name=t["TrailARN"]) or {}
        t["IsLogging"] = st.get("IsLogging")
        t["LatestDeliveryError"] = st.get("LatestDeliveryError")
        es = x.call(c, "get_event_selectors", region, TrailName=t["TrailARN"]) or {}
        t["EventSelectors"] = es.get("EventSelectors")
        t["AdvancedEventSelectors"] = es.get("AdvancedEventSelectors")
    return {"trails": trails}


def c_config(x: Ctx, region):
    c = x.client("config", region)
    d = {}
    d["recorders"] = (x.call(c, "describe_configuration_recorders", region) or {}).get("ConfigurationRecorders", [])
    d["recorder_status"] = (x.call(c, "describe_configuration_recorder_status", region) or {}).get(
        "ConfigurationRecordersStatus", [])
    nc = x.pages(c, "describe_compliance_by_config_rule", "ComplianceByConfigRules", region,
                 ComplianceTypes=["NON_COMPLIANT"])
    details = []
    for rule in nc[:300]:
        ev = x.pages(c, "get_compliance_details_by_config_rule", "EvaluationResults", region, limit=200,
                     ConfigRuleName=rule["ConfigRuleName"], ComplianceTypes=["NON_COMPLIANT"])
        for e in ev:
            q = dig(e, "EvaluationResultIdentifier.EvaluationResultQualifier", {})
            details.append({"rule": rule["ConfigRuleName"], "resourceType": q.get("ResourceType"),
                            "resourceId": q.get("ResourceId"), "annotation": e.get("Annotation")})
    d["noncompliant"] = details
    counts, token = [], None
    for _ in range(50):
        kw = {"nextToken": token} if token else {}
        r = x.call(c, "get_discovered_resource_counts", region, **kw)
        if not r:
            break
        counts.extend(r.get("resourceCounts", []))
        token = r.get("nextToken")
        if not token:
            break
    d["resource_counts"] = counts
    return d


def c_securityhub(x: Ctx, region):
    c = x.client("securityhub", region)
    hub = x.call(c, "describe_hub", region, ignore=("InvalidAccessException", "ResourceNotFoundException"))
    if not hub:
        return {"enabled": False}
    std = x.pages(c, "get_enabled_standards", "StandardsSubscriptions", region)
    filters = {"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
               "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"},
                                  {"Value": "NOTIFIED", "Comparison": "EQUALS"}],
               "ComplianceStatus": [{"Value": "PASSED", "Comparison": "NOT_EQUALS"}],
               "SeverityLabel": [{"Value": "INFORMATIONAL", "Comparison": "NOT_EQUALS"}],
               "Region": [{"Value": region, "Comparison": "EQUALS"}]}
    fs = x.pages(c, "get_findings", "Findings", region, Filters=filters, MaxResults=100)
    slim = [{"Id": f.get("Id"), "Product": f.get("ProductName"), "GeneratorId": f.get("GeneratorId"),
             "Title": f.get("Title"), "Description": (f.get("Description") or "")[:600],
             "Severity": dig(f, "Severity.Label"), "ControlId": dig(f, "Compliance.SecurityControlId"),
             "Resources": [{"Type": r.get("Type"), "Id": r.get("Id"), "Region": r.get("Region")}
                           for r in f.get("Resources", [])][:3],
             "Remediation": dig(f, "Remediation.Recommendation.Text"),
             "RemediationUrl": dig(f, "Remediation.Recommendation.Url"),
             "Types": f.get("Types", [])[:2]} for f in fs]
    return {"enabled": True, "standards": [{"arn": s.get("StandardsArn"), "status": s.get("StandardsStatus")} for s in std],
            "findings": slim}


def c_guardduty(x: Ctx, region):
    c = x.client("guardduty", region)
    dets = (x.call(c, "list_detectors", region) or {}).get("DetectorIds", [])
    if not dets:
        return {"enabled": False}
    det = dets[0]
    info = x.call(c, "get_detector", region, DetectorId=det) or {}
    ids = x.pages(c, "list_findings", "FindingIds", region, DetectorId=det,
                  FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}})
    findings = []
    for ch in chunks(ids, 50):
        r = x.call(c, "get_findings", region, DetectorId=det, FindingIds=ch) or {}
        for f in r.get("Findings", []):
            findings.append({"Id": f.get("Id"), "Type": f.get("Type"), "Title": f.get("Title"),
                             "Description": (f.get("Description") or "")[:600], "Severity": f.get("Severity"),
                             "ResourceType": dig(f, "Resource.ResourceType"),
                             "InstanceId": dig(f, "Resource.InstanceDetails.InstanceId"),
                             "AccessKeyId": dig(f, "Resource.AccessKeyDetails.AccessKeyId"),
                             "UserName": dig(f, "Resource.AccessKeyDetails.UserName"),
                             "Buckets": [b.get("Name") for b in dig(f, "Resource.S3BucketDetails", []) or []],
                             "EksCluster": dig(f, "Resource.EksClusterDetails.Name"),
                             "Count": dig(f, "Service.Count"), "UpdatedAt": f.get("UpdatedAt")})
    return {"enabled": info.get("Status") == "ENABLED", "status": info.get("Status"),
            "features": [{"Name": f.get("Name"), "Status": f.get("Status")} for f in info.get("Features", [])],
            "findings": findings}


def c_inspector(x: Ctx, region):
    c = x.client("inspector2", region)
    st = x.call(c, "batch_get_account_status", region, accountIds=[x.account_id]) or {}
    acc = (st.get("accounts") or [{}])[0]
    d = {"status": dig(acc, "state.status"), "resourceState": acc.get("resourceState")}
    if d["status"] not in ("ENABLED", "ENABLING"):
        return d
    fs = x.pages(c, "list_findings", "findings", region,
                 filterCriteria={"findingStatus": [{"comparison": "EQUALS", "value": "ACTIVE"}],
                                 "severity": [{"comparison": "NOT_EQUALS", "value": "INFORMATIONAL"}]})
    slim = []
    for f in fs:
        pv = f.get("packageVulnerabilityDetails") or {}
        slim.append({"arn": f.get("findingArn"), "type": f.get("type"), "title": f.get("title"),
                     "severity": f.get("severity"), "score": f.get("inspectorScore"),
                     "exploitAvailable": f.get("exploitAvailable"), "fixAvailable": f.get("fixAvailable"),
                     "epss": dig(f, "epss.score"), "cve": pv.get("vulnerabilityId"),
                     "packages": [{"name": p.get("name"), "version": p.get("version"),
                                   "fixedInVersion": p.get("fixedInVersion"), "manager": p.get("packageManager")}
                                  for p in pv.get("vulnerablePackages", [])][:5],
                     "resources": [{"type": r.get("type"), "id": r.get("id")} for r in f.get("resources", [])][:2],
                     "remediation": dig(f, "remediation.recommendation.text")})
    d["findings"] = slim
    cov = x.pages(c, "list_coverage", "coveredResources", region)
    d["coverage"] = [{"type": r.get("resourceType"), "id": r.get("resourceId"),
                      "status": dig(r, "scanStatus.statusCode"), "reason": dig(r, "scanStatus.reason")} for r in cov]
    return d


def c_access_analyzer(x: Ctx, region):
    c = x.client("accessanalyzer", region)
    ans = x.pages(c, "list_analyzers", "analyzers", region)
    out = {"analyzers": [{"name": a.get("name"), "type": a.get("type"), "status": a.get("status"), "arn": a.get("arn")}
                         for a in ans], "external": [], "unused": []}
    for a in ans:
        if a.get("status") != "ACTIVE":
            continue
        if a.get("type") in ("ACCOUNT", "ORGANIZATION"):
            fs = x.pages(c, "list_findings", "findings", region, analyzerArn=a["arn"],
                         filter={"status": {"eq": ["ACTIVE"]}})
            out["external"].extend([{k: f.get(k) for k in ("id", "resource", "resourceType", "isPublic",
                                                           "principal", "action", "condition", "resourceOwnerAccount")}
                                    for f in fs])
        elif "UNUSED" in (a.get("type") or ""):
            fs = x.pages(c, "list_findings_v2", "findings", region, analyzerArn=a["arn"],
                         filter={"status": {"eq": ["ACTIVE"]}})
            out["unused"].extend([{k: f.get(k) for k in ("id", "resource", "resourceType", "findingType")} for f in fs])
    return out


def c_detect_misc(x: Ctx, region):
    d = {}
    m = x.client("macie2", region)
    r = x.call(m, "get_macie_session", region, ignore=("AccessDeniedException", "ResourceNotFoundException"))
    d["macie"] = (r or {}).get("status")
    if d["macie"] == "ENABLED":
        st = x.call(m, "get_finding_statistics", region, groupBy="severity.description") or {}
        d["macie_findings_by_severity"] = st.get("countsByGroup", [])
    det = x.client("detective", region)
    d["detective_graphs"] = len((x.call(det, "list_graphs", region) or {}).get("GraphList", []))
    return d


def c_backup(x: Ctx, region):
    c = x.client("backup", region)
    return {"plans": x.pages(c, "list_backup_plans", "BackupPlansList", region),
            "vaults": [{k: v.get(k) for k in ("BackupVaultName", "Locked", "NumberOfRecoveryPoints", "EncryptionKeyArn",
                                              "MinRetentionDays")}
                       for v in x.pages(c, "list_backup_vaults", "BackupVaultList", region)],
            "protected": [{k: p.get(k) for k in ("ResourceArn", "ResourceType", "LastBackupTime")}
                          for p in x.pages(c, "list_protected_resources", "Results", region)]}


def c_dynamodb(x: Ctx, region):
    c = x.client("dynamodb", region)
    out = []
    for t in x.pages(c, "list_tables", "TableNames", region):
        d = (x.call(c, "describe_table", region, TableName=t) or {}).get("Table", {})
        pitr = x.call(c, "describe_continuous_backups", region, TableName=t) or {}
        out.append({"TableName": t, "TableArn": d.get("TableArn"), "SSE": d.get("SSEDescription"),
                    "DeletionProtectionEnabled": d.get("DeletionProtectionEnabled"),
                    "ItemCount": d.get("ItemCount"), "Replicas": len(d.get("Replicas", []) or []),
                    "PITR": dig(pitr, "ContinuousBackupsDescription.PointInTimeRecoveryDescription.PointInTimeRecoveryStatus")})
    return {"tables": out}


def c_efs(x: Ctx, region):
    c = x.client("efs", region)
    out = []
    for f in x.pages(c, "describe_file_systems", "FileSystems", region):
        bp = x.call(c, "describe_backup_policy", region, ignore=("PolicyNotFound",), FileSystemId=f["FileSystemId"])
        pol = x.call(c, "describe_file_system_policy", region, ignore=("PolicyNotFound",), FileSystemId=f["FileSystemId"])
        out.append({"FileSystemId": f["FileSystemId"], "Arn": f.get("FileSystemArn"), "Encrypted": f.get("Encrypted"),
                    "OneZone": bool(f.get("AvailabilityZoneName")), "MountTargets": f.get("NumberOfMountTargets"),
                    "Backup": dig(bp or {}, "BackupPolicy.Status"),
                    "Policy": json.loads(pol["Policy"]) if pol and pol.get("Policy") else None})
    return {"file_systems": out}


def c_logs(x: Ctx, region):
    c = x.client("logs", region)
    lg = x.pages(c, "describe_log_groups", "logGroups", region, limit=20000)
    return {"log_groups": [{"name": g.get("logGroupName"), "retention": g.get("retentionInDays"),
                            "kms": bool(g.get("kmsKeyId")), "storedBytes": g.get("storedBytes")} for g in lg]}


def c_data_misc(x: Ctx, region):
    """Redshift, Kinesis, MSK, MQ, Glue, EMR."""
    d = {}
    rs = x.client("redshift", region)
    cls = x.pages(rs, "describe_clusters", "Clusters", region)
    for cl in cls:
        ssl = None
        for pg in cl.get("ClusterParameterGroups", []):
            ps = x.pages(rs, "describe_cluster_parameters", "Parameters", region,
                         ParameterGroupName=pg["ParameterGroupName"])
            for p in ps:
                if p.get("ParameterName") == "require_ssl":
                    ssl = p.get("ParameterValue")
        cl["RequireSSL"] = ssl
    d["redshift"] = [{k: c.get(k) for k in ("ClusterIdentifier", "PubliclyAccessible", "Encrypted", "ClusterVersion",
                                            "AutomatedSnapshotRetentionPeriod", "EnhancedVpcRouting", "MultiAZ",
                                            "RequireSSL", "NumberOfNodes")} for c in cls]
    k = x.client("kinesis", region)
    streams = []
    for s in x.pages(k, "list_streams", "StreamNames", region):
        r = (x.call(k, "describe_stream_summary", region, StreamName=s) or {}).get("StreamDescriptionSummary", {})
        streams.append({"StreamName": s, "EncryptionType": r.get("EncryptionType")})
    d["kinesis"] = streams
    msk = x.client("kafka", region)
    clusters = []
    for cl in x.pages(msk, "list_clusters_v2", "ClusterInfoList", region):
        prov = cl.get("Provisioned") or {}
        cv = x.call(msk, "get_compatible_kafka_versions", region, ClusterArn=cl["ClusterArn"]) or {}
        clusters.append({"ClusterName": cl.get("ClusterName"), "ClusterArn": cl.get("ClusterArn"),
                         "Type": cl.get("ClusterType"),
                         "KafkaVersion": dig(prov, "CurrentBrokerSoftwareInfo.KafkaVersion"),
                         "ClientBroker": dig(prov, "EncryptionInfo.EncryptionInTransit.ClientBroker"),
                         "InCluster": dig(prov, "EncryptionInfo.EncryptionInTransit.InCluster"),
                         "PublicAccess": dig(prov, "BrokerNodeGroupInfo.ConnectivityInfo.PublicAccess.Type"),
                         "Unauthenticated": dig(prov, "ClientAuthentication.Unauthenticated.Enabled"),
                         "Brokers": prov.get("NumberOfBrokerNodes"),
                         "CompatibleVersions": cv.get("CompatibleKafkaVersions", [])})
    d["msk"] = clusters
    mq = x.client("mq", region)
    brokers = []
    for b in x.pages(mq, "list_brokers", "BrokerSummaries", region):
        r = x.call(mq, "describe_broker", region, BrokerId=b["BrokerId"]) or {}
        brokers.append({k: r.get(k) for k in ("BrokerName", "BrokerArn", "EngineType", "EngineVersion",
                                              "PubliclyAccessible", "AutoMinorVersionUpgrade", "DeploymentMode",
                                              "EncryptionOptions", "Logs")})
    d["mq"] = brokers
    g = x.client("glue", region)
    r = x.call(g, "get_data_catalog_encryption_settings", region)
    d["glue_catalog_encryption"] = (r or {}).get("DataCatalogEncryptionSettings")
    emr = x.client("emr", region)
    r = x.call(emr, "get_block_public_access_configuration", region)
    d["emr_block_public_access"] = dig(r or {}, "BlockPublicAccessConfiguration.BlockPublicSecurityGroupRules")
    return d


def c_app_misc(x: Ctx, region):
    """CodeBuild, SageMaker, Cognito, Elastic Beanstalk, Auto Scaling, Transfer Family."""
    d = {}
    cb = x.client("codebuild", region)
    projs = []
    for ch in chunks(x.pages(cb, "list_projects", "projects", region), 100):
        for p in (x.call(cb, "batch_get_projects", region, names=ch) or {}).get("projects", []):
            env = p.get("environment", {})
            projs.append({"name": p.get("name"), "privilegedMode": env.get("privilegedMode"), "image": env.get("image"),
                          "envVars": [{"name": v.get("name"), "type": v.get("type")}
                                      for v in env.get("environmentVariables", [])]})
    d["codebuild"] = projs
    sm = x.client("sagemaker", region)
    nbs = []
    for n in x.pages(sm, "list_notebook_instances", "NotebookInstances", region):
        r = x.call(sm, "describe_notebook_instance", region, NotebookInstanceName=n["NotebookInstanceName"]) or {}
        nbs.append({k: r.get(k) for k in ("NotebookInstanceName", "DirectInternetAccess", "RootAccess", "KmsKeyId",
                                          "PlatformIdentifier", "NotebookInstanceStatus", "SubnetId")})
    d["sagemaker_notebooks"] = nbs
    cg = x.client("cognito-idp", region)
    pools = []
    for p in x.pages(cg, "list_user_pools", "UserPools", region, MaxResults=60):
        r = (x.call(cg, "describe_user_pool", region, UserPoolId=p["Id"]) or {}).get("UserPool", {})
        pools.append({"Id": p["Id"], "Name": p.get("Name"), "Mfa": r.get("MfaConfiguration"),
                      "AdvancedSecurity": dig(r, "UserPoolAddOns.AdvancedSecurityMode"),
                      "PasswordPolicy": dig(r, "Policies.PasswordPolicy"), "DeletionProtection": r.get("DeletionProtection")})
    d["cognito_pools"] = pools
    eb = x.client("elasticbeanstalk", region)
    d["beanstalk"] = [{k: e.get(k) for k in ("EnvironmentName", "PlatformArn", "SolutionStackName", "Status", "Health")}
                      for e in (x.call(eb, "describe_environments", region) or {}).get("Environments", [])]
    asg = x.client("autoscaling", region)
    d["asgs"] = [{k: a.get(k) for k in ("AutoScalingGroupName", "AvailabilityZones", "MinSize", "MaxSize",
                                        "DesiredCapacity", "LaunchConfigurationName", "LaunchTemplate",
                                        "HealthCheckType")} | {"InstanceIds": [i["InstanceId"] for i in a.get("Instances", [])]}
                 for a in x.pages(asg, "describe_auto_scaling_groups", "AutoScalingGroups", region)]
    d["launch_configurations"] = [{"Name": l.get("LaunchConfigurationName"),
                                   "HttpTokens": dig(l, "MetadataOptions.HttpTokens"),
                                   "AssociatePublicIpAddress": l.get("AssociatePublicIpAddress")}
                                  for l in x.pages(asg, "describe_launch_configurations", "LaunchConfigurations", region)]
    tf = x.client("transfer", region)
    servers = []
    for s in x.pages(tf, "list_servers", "Servers", region):
        r = (x.call(tf, "describe_server", region, ServerId=s["ServerId"]) or {}).get("Server", {})
        servers.append({k: r.get(k) for k in ("ServerId", "Arn", "Protocols", "SecurityPolicyName", "EndpointType",
                                              "IdentityProviderType", "State")})
    d["transfer_servers"] = servers
    return d


def c_wellarchitected(x: Ctx, region):
    c = x.client("wellarchitected", region)
    wls = x.pages(c, "list_workloads", "WorkloadSummaries", region)
    out = []
    for w in wls:
        lenses = x.pages(c, "list_lens_reviews", "LensReviewSummaries", region, WorkloadId=w["WorkloadId"])
        imps = []
        for l in lenses:
            imps.extend([{"lens": l.get("LensAlias"), **i} for i in x.pages(
                c, "list_lens_review_improvements", "ImprovementSummaries", region,
                WorkloadId=w["WorkloadId"], LensAlias=l.get("LensAlias") or l.get("LensArn"))
                if i.get("Risk") in ("HIGH", "MEDIUM")])
        out.append({"WorkloadId": w["WorkloadId"], "WorkloadName": w.get("WorkloadName"),
                    "RiskCounts": w.get("RiskCounts"), "Improvements": imps})
    return {"workloads": out}


def c_tagging_inventory(x: Ctx, region):
    c = x.client("resourcegroupstaggingapi", region)
    res = x.pages(c, "get_resources", "ResourceTagMappingList", region, limit=50000)
    return {"arns": [r["ResourceARN"] for r in res]}


GLOBAL_COLLECTORS = {
    "iam": c_iam, "account": c_account, "s3": c_s3, "cloudfront": c_cloudfront,
    "route53": c_route53, "global_tools": c_global_security_tools,
}
REGIONAL_COLLECTORS = {
    "ec2": (c_ec2, "ec2"), "ssm": (c_ssm, "ssm"), "elb": (c_elb, "elbv2"), "acm": (c_acm, "acm"),
    "rds": (c_rds, "rds"), "elasticache": (c_elasticache, "elasticache"), "opensearch": (c_opensearch, "opensearch"),
    "eks": (c_eks, "eks"), "ecs": (c_ecs, "ecs"), "ecr": (c_ecr, "ecr"), "lambda": (c_lambda, "lambda"),
    "apigateway": (c_apigateway, "apigateway"), "sqs": (c_sqs, "sqs"), "sns": (c_sns, "sns"), "kms": (c_kms, "kms"),
    "secrets": (c_secrets, "secretsmanager"), "cloudtrail": (c_cloudtrail, "cloudtrail"), "config": (c_config, "config"),
    "securityhub": (c_securityhub, "securityhub"), "guardduty": (c_guardduty, "guardduty"),
    "inspector": (c_inspector, "inspector2"), "access_analyzer": (c_access_analyzer, "accessanalyzer"),
    "detect_misc": (c_detect_misc, "macie2"), "backup": (c_backup, "backup"), "dynamodb": (c_dynamodb, "dynamodb"),
    "efs": (c_efs, "efs"), "logs": (c_logs, "logs"), "data_misc": (c_data_misc, "redshift"),
    "app_misc": (c_app_misc, "codebuild"), "wellarchitected": (c_wellarchitected, "wellarchitected"),
    "inventory": (c_tagging_inventory, "resourcegroupstaggingapi"),
}


def main():
    ap = argparse.ArgumentParser(description="Coleta read-only de seguranca AWS (uma conta por execucao)")
    ap.add_argument("--profile", help="perfil do AWS CLI (ou use variaveis de ambiente)")
    ap.add_argument("--regions", default="all", help="all (padrao) ou lista separada por virgula")
    ap.add_argument("--out", default="./audit-out")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--max-items", type=int, default=5000, help="limite de itens por chamada paginada")
    ap.add_argument("--only", help="coletores separados por virgula (ex.: ec2,rds,iam)")
    ap.add_argument("--skip", help="coletores a pular")
    args = ap.parse_args()

    session = boto3.Session(profile_name=args.profile) if args.profile else boto3.Session()
    sts = session.client("sts")
    ident = sts.get_caller_identity()
    account = ident["Account"]
    partition = ident["Arn"].split(":")[1]
    home = "us-east-1" if partition == "aws" else session.region_name
    x = Ctx(session, account, args.max_items)

    ec2 = session.client("ec2", region_name=home)
    enabled = [r["RegionName"] for r in ec2.describe_regions(
        Filters=[{"Name": "opt-in-status", "Values": ["opt-in-not-required", "opted-in"]}])["Regions"]]
    regions = enabled if args.regions == "all" else [r.strip() for r in args.regions.split(",") if r.strip() in enabled]

    only = set(args.only.split(",")) if args.only else None
    skip = set(args.skip.split(",")) if args.skip else set()
    want = lambda n: (only is None or n in only) and n not in skip  # noqa

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(args.out, account, ts)
    os.makedirs(os.path.join(outdir, "raw"), exist_ok=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat()

    results = {}
    tasks = []
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        for name, fn in GLOBAL_COLLECTORS.items():
            if want(name):
                tasks.append((ex.submit(fn, x, home), name, GLOBAL))
        for name, (fn, svc) in REGIONAL_COLLECTORS.items():
            if not want(name):
                continue
            avail = set(session.get_available_regions(svc, partition_name=partition)) or set(regions)
            for r in regions:
                if r in avail:
                    tasks.append((ex.submit(fn, x, r), name, r))
        total, done = len(tasks), 0
        for fut, name, region in tasks:
            try:
                data = fut.result()
            except Exception as e:  # noqa
                x.err(name, region, "collector", e)
                data = None
            done += 1
            if data is not None:
                results.setdefault(name, {})[region] = data
            print(f"[{done}/{total}] {name} {region}", file=sys.stderr)

    for name, data in results.items():
        with open(os.path.join(outdir, "raw", f"{name}.json"), "w") as fh:
            json.dump(data, fh, default=jdefault)

    alias = (results.get("iam", {}).get(GLOBAL, {}).get("aliases") or [None])[0]
    meta = {"tool_version": TOOL_VERSION, "account_id": account, "account_alias": alias, "partition": partition,
            "caller_arn": ident["Arn"], "regions": regions, "started": started,
            "finished": dt.datetime.now(dt.timezone.utc).isoformat(), "collectors": sorted(results.keys()),
            "errors": x.errors, "notes": x.notes}
    with open(os.path.join(outdir, "meta.json"), "w") as fh:
        json.dump(meta, fh, default=jdefault, indent=1)
    denied = sum(1 for e in x.errors if e["kind"] == "access_denied")
    print(json.dumps({"output_dir": outdir, "account_id": account, "alias": alias, "regions": len(regions),
                      "errors": len(x.errors), "access_denied": denied}, indent=1))


if __name__ == "__main__":
    main()
