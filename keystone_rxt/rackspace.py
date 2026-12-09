# Copyright 2023 Cloudnull <kevin@cloudnull.com>
#
# Licensed under the Apache License, Version 2.0 (the "License"); you may
# not use this file except in compliance with the License. You may obtain
# a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
# WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
# License for the specific language governing permissions and limitations
# under the License.

from datetime import datetime
from dateutil import parser
import re
import hashlib
import inspect
import json
import time

import urllib.parse as urlparse

import keystone.conf.utils
import requests
from requests import adapters
from urllib3.util import retry
from oslo_log import log
from oslo_log import formatters
import flask

from keystone.auth.plugins import base
from keystone.auth.plugins import mapped
from keystone.auth.plugins import password
from keystone.auth.plugins import totp
from keystone.common import cache as ks_cache
import keystone.conf
from keystone import exception
from keystone.i18n import _

keystone.conf.CONF.set_override("caching", True, group="federation")

RXT_SESSION_CACHE = ks_cache.create_region(name="rxt_sess")
ks_cache.cache.configure_cache_region(keystone.conf.CONF, RXT_SESSION_CACHE)
RXT_SESSION_CACHE.expiration_time = 120

RXT_SERVICE_CACHE = ks_cache.create_region(name="rxt_srv")
ks_cache.cache.configure_cache_region(keystone.conf.CONF, RXT_SERVICE_CACHE)
RXT_SERVICE_CACHE.expiration_time = 120

RXT_ROLE_CACHE = ks_cache.create_region(name="rxt_role")
ks_cache.cache.configure_cache_region(keystone.conf.CONF, RXT_ROLE_CACHE)
RXT_ROLE_CACHE.expiration_time = 120

LOG = log.getLogger(__name__)
PROVIDERS = mapped.PROVIDERS
RACKSPACE_US_IDENTITY_URL = "https://identity.api.rackspacecloud.com"
RACKSPACE_UK_IDENTITY_URL = "https://lon.identity.api.rackspacecloud.com"
UK_DDI_PREFIX = "100"
REQUEST_TIMEOUT = 30
UPSTREAM_REQUEST_ID_HEADERS = (
    "X-Trans-Id",
    "X-Openstack-Request-Id",
    "X-Request-Id",
    "Request-Id",
)
# Upper bound on tenant collection pages. A collection that does not finish
# within this many pages is treated as unreadable rather than partial.
TENANT_PAGE_LIMIT = 50
DDI_FLEX_PROJECT = re.compile(r"^[0-9]+_Flex$")
# Request marker set only when Rackspace Identity returned a complete role and
# tenant view. Stale project-role grants are revoked only when it is present,
# so partial or failed IdP responses can never remove existing access.
RXT_RECONCILE_ROLES_ENV = "RXT_ReconcileRoles"
ROLE_ATTRIBUTE = keystone.conf.cfg.ListOpt(
    "role_attribute",
    help=keystone.conf.utils.fmt(
        """The attributes to use for roles granting account access.

Each attribute can be any role within the Rackspace Identity API. Specify
multiple attributes as a comma-separated list. The system will process each
attribute as a prefix sourcing the `tenantId` from the `user` `roles` found
within the Rackspace Identity API catalog.

If an empty list is used, no IdP-derived projects are added. Direct
authentication still includes an existing local DDI project.
"""
    ),
    default=["os_flex"],
)
ROLE_ATTRIBUTE_ENFORCEMENT = keystone.conf.cfg.BoolOpt(
    "role_attribute_enforcement",
    help=keystone.conf.utils.fmt(
        """Retained for compatibility with existing configurations.

Rackspace Identity projects are always limited to configured role attributes.
Direct authentication also includes an existing local {DDI}_Flex project.
""",
    ),
    default=False,
)

keystone.conf.CONF.register_opts(
    [ROLE_ATTRIBUTE, ROLE_ATTRIBUTE_ENFORCEMENT], group="rackspace"
)


def _flex_tenant_prefixes():
    return tuple(
        role_attr
        for role_attr in keystone.conf.CONF.rackspace.role_attribute
        if role_attr
    )

# NOTE(cloudnull): The roles defined here are the roles that are
#                  expected to be returned from the Rackspace Identity
#                  API. The roles are used to map the user to the
#                  appropriate project and role.
RXT_ROLES = {
    "autoscale": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "bigdata": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cbs": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cdb": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cdn": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cloudBackup": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cloudfeeds": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cloudImages": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "cloudNetworks": {
        "admin": "network_member",
        "creator": "network_creator",
        "default": None,
        "observer": "network_observer",
    },
    "compute": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "dnsaas": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "heat": {
        "admin": "heat_stack_user",
        "creator": "heat_stack_user",
        "default": None,
        "observer": "heat_stack_user",
    },
    "identity": {
        "admin": "member",
        "creator": "reader",
        "default": "reader",
        "tenant-access": "reader",
        "user-admin": "member",
        "observer": "reader",
    },
    "LBaaS": {
        "admin": "load-balancer_member",
        "creator": "load-balancer_member",
        "default": None,
        "observer": "load-balancer_observer",
    },
    "monitoring": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "nova": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "object-store": {
        "admin": "creator",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
    "rms": {
        "admin": "member",
        "creator": "creator",
        "default": None,
        "observer": "reader",
    },
}
SESSION_ID_REGEX = re.compile(r"""sessionId='(.*?[^\\])'""")


def _safe_log_value(value, max_length=255):
    """Return a bounded, single-line value suitable for structured logs."""

    if not value:
        return "-"
    return re.sub(r"[^A-Za-z0-9._:/-]", "_", str(value))[:max_length]


def _upstream_request_id(response):
    """Return a sanitized correlation ID supplied by Rackspace Identity."""

    for header in UPSTREAM_REQUEST_ID_HEADERS:
        value = response.headers.get(header)
        if value:
            return _safe_log_value(value)
    return "-"


class SecretFilter(formatters.ContextFormatter):
    """Filter to sanitize sensitive headers in log records."""

    SECRET_HEADERS = {"X-SessionId", "X-Auth-Token", "Cookie"}

    def sanitize(self, data):
        """Sanitize sensitive data in the log record.

        This method will replace sensitive headers with "***" in the log
        record. If the data is a dictionary, it will iterate through the
        items and replace the values of the sensitive headers with "***".
        If the data is not a dictionary, it will return the data as is.
        :param data: The data to be sanitized.

        :type data: dict or any
        :returns: Sanitized data with sensitive headers replaced.
        :rtype: dict or any
        """

        if isinstance(data, dict):
            return {
                k: ("***" if k in self.SECRET_HEADERS else v)
                for k, v in data.items()
            }
        return data

    def format(self, record):
        """Format the log record.

        :param record: The log record to be formatted.
        :type record: logging.LogRecord
        :returns: The formatted log record with sanitized message.
        :rtype: str
        """

        record.msg = self.sanitize(record.msg)
        return super().format(record)


# Ensure that the SecretFilter is applied to all log handlers.
for handler in LOG.handlers:
    handler.addFilter(SecretFilter())


class RuleProcessor(mapped.utils.RuleProcessor):
    """Rule processor subclass to dynamically map multiple projects.

    This class will dynamically map multiple projects based on the
    provided mapping rules. The class will iterate through the mapping
    rules to find assertions that are valid and return the mapped
    properties.

    The system ensures that an account with multiple roles defined by
    `role_attribute` automatically map to `projects` with expected RBAC.
    """

    def process(self, assertion_data):
        """Transform assertion to a dictionary.

        The dictionary contains mapping of user name and group ids
        based on mapping rules.

        This function will iterate through the mapping rules to find
        assertions that are valid.

        :param assertion_data: an assertion containing values from an IdP
        :type assertion_data: dict

        Example assertion_data::

            {
                'RXT_UserName': 'testacct',
                'RXT_Email': 'testacct@example.com',
                'RXT_DomainID': 'rackspace_cloud_domain',
                'RXT_TenantName': '00000000-0000-0000-0000-000000000000;0000000_Flex',
                'RXT_TenantID': '00000000-0000-0000-0000-000000000000;0000000_Flex',
                'RXT_orgPersonType': 'default;tenant-access'
            }

        :returns: dictionary with user and projects mapping

        The expected return structure is::
            {
                "user": {
                    "name": "testacct",
                    "email": "testacct@example.com",
                    "domain": {
                        "name": "rackspace_cloud_domain"
                    },
                    "type": "ephemeral",
                },
                "group_ids": [],
                "group_names": [],
                "projects": [
                    {
                        "name": "00000000-0000-0000-0000-000000000000",
                        "domain": {"name": "rackspace_cloud_domain"},
                        "roles": [
                            {"name": "member"},
                            {"name": "load-balancer_member"},
                            {"name": "heat_stack_user"},
                        ],
                    },
                    {
                        "name": "0000000_Flex",
                        "domain": {
                            "name": "rackspace_cloud_domain"
                        },
                        "roles": [
                            {"name": "member"},
                            {"name": "load-balancer_member"},
                            {"name": "heat_stack_user"},
                        ],
                    },
                ],
            }
        """
        # Assertions will come in as string key-value pairs, and will use a
        # semi-colon to indicate multiple values, i.e. groups.
        # This will create a new dictionary where the values are arrays, and
        # any multiple values are stored in the arrays.
        assertion = {
            n: v.split(";")
            for n, v in assertion_data.items()
            if isinstance(v, str)
        }
        identity_values = []

        LOG.debug(_("rules: %s"), self.rules)
        for rule in self.rules:
            direct_maps = self._verify_all_requirements(
                rule["remote"], assertion
            )

            # If the compare comes back as None, then the rule did not apply
            # to the assertion data, go on to the next rule
            if direct_maps is None:
                continue

            # If there are no direct mappings, then add the local mapping
            # directly to the array of saved values. However, if there is
            # a direct mapping, then perform variable replacement.
            if not direct_maps:
                identity_values += rule["local"]
            else:
                LOG.debug(_("original_direct_maps: %s"), direct_maps)
                new_direct_maps = list()
                for map_index, map_value in enumerate(direct_maps):
                    if isinstance(map_value, list):
                        for iso_value in map_value:
                            _copy_direct_maps = list(direct_maps)
                            _copy_direct_maps[map_index] = iso_value
                            _direct_map = mapped.utils.DirectMaps()
                            for item in _copy_direct_maps:
                                _direct_map.add([item])
                            else:
                                LOG.debug(_("new_direct_map: %s"), _direct_map)
                                new_direct_maps.append(_direct_map)

                for local in rule["local"]:
                    if new_direct_maps:
                        new_local = dict()
                        for direct_map in new_direct_maps:
                            new_local = self._merge_dict(
                                new_local,
                                self._update_local_mapping(local, direct_map),
                            )
                        identity_values.append(new_local)
                    else:
                        new_local = self._update_local_mapping(
                            local, direct_maps
                        )
                        identity_values.append(new_local)

        LOG.debug(_("identity_values: %s"), identity_values)
        mapped_properties = self._transform(identity_values)

        LOG.debug(_("mapped_properties: %s"), mapped_properties)
        return mapped_properties

    def _merge_dict(self, base, new, extend=True):
        """Recursively merge new into base.

        :param base: Base dictionary to load items into
        :type base: Dictionary
        :param new: New dictionary to merge items from
        :type new: Dictionary
        :param extend: Boolean option to enable or disable extending
                       iterable arrays.
        :type extend: Boolean
        :returns: Dictionary
        """

        if isinstance(new, dict):
            for key, value in new.items():
                if key not in base:
                    base[key] = value
                elif extend and isinstance(value, dict):
                    base[key] = self._merge_dict(
                        base=base.get(key, {}), new=value, extend=extend
                    )
                elif extend and isinstance(value, list):
                    base[key].extend(value)
                elif extend and isinstance(value, (tuple, set)):
                    if isinstance(base.get(key), tuple):
                        base[key] += tuple(value)
                    elif isinstance(base.get(key), set):
                        base[key].update(value)
                else:
                    base[key] = new[key]
        elif isinstance(new, list):
            if extend:
                base.extend(new)
            else:
                base = new

        return base


class RuleProcessorToHonorDomainOption(
    mapped.utils.RuleProcessorToHonorDomainOption, RuleProcessor
):
    """RuleProcessorToHonorDomainOption for dynamic scheme v2.0.

    The RuleProcessorToHonorDomainOption class is used to dynamically map
    multiple projects based on the provided mapping rules. The class will
    iterate through the mapping rules to find assertions that are valid and
    return the mapped properties. The system ensures that an account with
    multiple roles defined by `role_attribute` automatically map to `projects`
    with expected RBAC.

    The subclass will ensure that the Rackspace plugin is scheme v2.0
    compatible.
    """


def _project_projects(
    shadow_projects,
    idp_domain_id,
    existing_roles,
    user,
    assignment_api,
    resource_api,
):
    """Project the identity provider's mapped projects and roles.

    Keystone's supported handler contracts are normalized before reaching
    this helper. Mapped projects are created or updated and the mapped roles
    are granted. When Rackspace Identity returned a complete view of the
    user's access, direct project-role grants that it no longer supplies are
    revoked so Keystone matches the identity provider. Missing local DDI Flex
    projects are not created.
    """
    desired_grants = set()
    for shadow_project in shadow_projects:
        mapped.configure_project_domain(
            shadow_project, idp_domain_id, resource_api
        )
        try:
            project = resource_api.get_project_by_name(
                shadow_project["name"], shadow_project["domain"]["id"]
            )
        except exception.ProjectNotFound:
            project_name = shadow_project["name"]
            if isinstance(project_name, str) and DDI_FLEX_PROJECT.match(
                project_name
            ):
                LOG.debug(
                    _(
                        "Local DDI Flex project %s does not exist; skipping "
                        "projection for user %s."
                    ),
                    project_name,
                    user["id"],
                )
                continue
            LOG.info(
                _(
                    "Project %s does not exist. It will be "
                    "automatically provisioned for user %s.",
                ),
                shadow_project["name"],
                user["id"],
            )
            project_ref = {
                "id": hashlib.shake_256(
                    shadow_project["name"].encode("utf-8")
                ).hexdigest(length=16),
                "name": shadow_project["name"],
                "domain_id": shadow_project["domain"]["id"],
            }
            project = resource_api.create_project(
                project_ref["id"], project_ref
            )

        project_role_ids = {
            existing_roles[shadow_role["name"]]["id"]
            for shadow_role in shadow_project["roles"]
        }

        # Add roles supplied by Rackspace Identity to each mapped project.
        req_roles = flask.request.environ.get("RXT_orgPersonType", "reader")
        for role in req_roles.split(";"):
            if role in existing_roles:
                project_role_ids.add(existing_roles[role]["id"])
            else:
                # An unknown role cannot be granted, and it is also absent
                # from the desired state used to revoke stale grants.
                LOG.warning(
                    _(
                        "Role %s supplied by Rackspace Identity for user %s "
                        "does not exist in Keystone and will not be granted "
                        "on project %s."
                    ),
                    role,
                    user["id"],
                    project["id"],
                )

        for role_id in sorted(project_role_ids):
            assignment_api.create_grant(
                role_id,
                user_id=user["id"],
                project_id=project["id"],
            )
            desired_grants.add((project["id"], role_id))

        # Preserve the existing additive behavior for project attributes.
        update_needed = False
        for shadow_tag in shadow_project.get("tags", list()):
            shadow_tag = shadow_tag.get("project_tag")
            if shadow_tag and shadow_tag not in project["tags"]:
                project["tags"].append(shadow_tag)
                update_needed = True

        description = (shadow_project.get("description") or "").strip()
        if description and project.get("description") != description:
            project["description"] = description
            update_needed = True

        metadata = shadow_project.get("metadata", list())
        for item in metadata:
            if item["key"] not in project:
                project[item["key"]] = item["value"]
                update_needed = True

        if update_needed:
            resource_api.update_project(
                project_id=project["id"], project=project
            )

    _revoke_stale_project_grants(
        desired_grants, user, assignment_api, resource_api
    )


def _list_direct_project_grants(user, assignment_api):
    """Return the user's own non-inherited project-role grants.

    Rackspace Identity only projects direct project-role grants, so every
    other kind of access the user holds is left alone. Filtering by
    ``user_id`` returns user-actor assignments only, which is what excludes
    group-derived access; domain assignments carry no ``project_id``; and
    inherited assignments are reported through ``inherited_to_projects``.

    The ``indirect`` check guards the assumption that this listing is not
    expanded. Keystone sets that key only for effective assignments, which
    this call does not request, so dropping the check would let a later
    switch to ``effective=True`` silently revoke group-derived access.
    """
    direct_grants = set()
    for assignment in assignment_api.list_role_assignments(
        user_id=user["id"]
    ):
        project_id = assignment.get("project_id")
        if not project_id or assignment.get("indirect"):
            continue
        if assignment.get("inherited_to_projects"):
            continue
        if assignment.get("user_id") != user["id"]:
            continue
        direct_grants.add((project_id, assignment["role_id"]))

    return direct_grants


def _revoke_stale_project_grants(
    desired_grants, user, assignment_api, resource_api
):
    """Revoke direct project grants the identity provider no longer supplies.

    Revocation is skipped unless the authentication path recorded a complete
    Rackspace Identity response, so a failed or partial lookup never removes
    existing access.
    """
    if flask.request.environ.get(RXT_RECONCILE_ROLES_ENV) != "true":
        LOG.info(
            _(
                "Skipping role reconciliation for user %s because this login "
                "recorded no complete Rackspace Identity role and tenant "
                "view; %s project-role grants were applied and none were "
                "revoked."
            ),
            user["id"],
            len(desired_grants),
        )
        return

    if not desired_grants:
        # An empty projection is not a credible authoritative state, so it
        # must never be used to revoke every grant the user holds.
        LOG.warning(
            _(
                "Skipping role reconciliation for user %s because the "
                "identity provider projected no project-role grants."
            ),
            user["id"],
        )
        return

    stale_grants = _list_direct_project_grants(user, assignment_api)
    stale_grants -= desired_grants

    protected_project_ids = set()
    for project_id in {grant[0] for grant in stale_grants}:
        try:
            project = resource_api.get_project(project_id)
        except exception.ProjectNotFound:
            continue
        project_name = project.get("name")
        if isinstance(project_name, str) and DDI_FLEX_PROJECT.match(
            project_name
        ):
            protected_project_ids.add(project_id)

    if protected_project_ids:
        stale_grants = {
            grant
            for grant in stale_grants
            if grant[0] not in protected_project_ids
        }
        LOG.info(
            _(
                "Preserved direct grants for user %s on %s local DDI Flex "
                "projects during role reconciliation."
            ),
            user["id"],
            len(protected_project_ids),
        )

    if not stale_grants:
        # The common case on every login. Logged at debug so the info level
        # records only reconciliations that changed or withheld access.
        LOG.debug(
            _(
                "Role reconciliation complete for user %s: %s project-role "
                "grants match Rackspace Identity and none were stale."
            ),
            user["id"],
            len(desired_grants),
        )
        return

    revoked = 0
    for project_id, role_id in sorted(stale_grants):
        try:
            assignment_api.delete_grant(
                role_id, user_id=user["id"], project_id=project_id
            )
        except exception.NotFound:
            # A concurrent login may have revoked the same stale grant, and a
            # grant referencing a deleted role or project cannot be revoked
            # here. Neither case should fail an otherwise successful login.
            LOG.info(
                _(
                    "Role %s for user %s on project %s could not be revoked "
                    "because it no longer exists."
                ),
                role_id,
                user["id"],
                project_id,
            )
            continue

        revoked += 1
        LOG.info(
            _(
                "Revoked role %s for user %s on project %s because Rackspace "
                "Identity no longer supplies it."
            ),
            role_id,
            user["id"],
            project_id,
        )

    LOG.info(
        _(
            "Role reconciliation complete for user %s: applied %s "
            "project-role grants and revoked %s stale grants."
        ),
        user["id"],
        len(desired_grants),
        revoked,
    )


def _handle_projects_from_mapping_pre_2026_1(
    shadow_projects,
    idp_domain_id,
    existing_roles,
    user,
    assignment_api,
    resource_api,
):
    """Adapt Keystone's pre-2026.1 handler contract to RXT projection."""
    return _project_projects(
        shadow_projects,
        idp_domain_id,
        existing_roles,
        user,
        assignment_api,
        resource_api,
    )


def _handle_projects_from_mapping_2026_1(
    shadow_projects,
    existing_roles,
    user,
    schema_version,
    assignment_api,
    resource_api,
):
    """Adapt Keystone's 2026.1 handler contract to RXT projection.

    RXT mappings use additive schema 2.0 behavior, so ``schema_version`` is
    accepted for API compatibility but does not alter projection semantics.
    """
    idp_domain_id = user.get("domain_id")
    if idp_domain_id is None:
        idp_domain_id = (user.get("domain") or {}).get("id")

    return _project_projects(
        shadow_projects,
        idp_domain_id,
        existing_roles,
        user,
        assignment_api,
        resource_api,
    )


def _select_project_mapping_handler(upstream_handler):
    """Return the RXT adapter matching Keystone's installed API contract."""
    if upstream_handler is None:
        raise RuntimeError(
            "Unsupported Keystone project-mapping API: "
            "handle_projects_from_mapping is not defined"
        )

    upstream_signature = inspect.signature(upstream_handler)
    supported_handlers = (
        _handle_projects_from_mapping_pre_2026_1,
        _handle_projects_from_mapping_2026_1,
    )

    for handler in supported_handlers:
        if upstream_signature == inspect.signature(handler):
            return handler

    expected_signatures = ", ".join(
        str(inspect.signature(handler)) for handler in supported_handlers
    )
    raise RuntimeError(
        "Unsupported Keystone handle_projects_from_mapping signature "
        f"{upstream_signature}; expected one of: {expected_signatures}"
    )


# Capture the original Keystone function before installing the process-wide
# RXT override. Missing or unknown private API contracts fail during plugin
# initialization instead of allowing arguments to misbind at login time.
_UPSTREAM_HANDLE_PROJECTS_FROM_MAPPING = getattr(
    mapped, "handle_projects_from_mapping", None
)
_handle_projects_from_mapping = _select_project_mapping_handler(
    _UPSTREAM_HANDLE_PROJECTS_FROM_MAPPING
)
mapped.handle_projects_from_mapping = _handle_projects_from_mapping

# Extend Keystone's schema 2.0 project mapping with RXT project attributes.
mapped.utils.PROJECTS_SCHEMA_2_0["items"]["properties"]["tags"] = {
    "type": "array",
    "items": {
        "type": "object",
        "required": ["project_tag"],
        "properties": {
            "project_tag": {"type": "string"},
        },
        "additionalProperties": False,
    },
}
mapped.utils.PROJECTS_SCHEMA_2_0["items"]["properties"]["metadata"] = {
    "type": "array",
    "items": {
        "type": "object",
        "required": ["key", "value"],
        "properties": {
            "key": {"type": "string"},
            "value": {"type": "string"},
        },
        "additionalProperties": False,
    },
}
mapped.utils.PROJECTS_SCHEMA_2_0["items"]["properties"]["description"] = {
    "type": "string"
}
mapped.utils.IDP_ATTRIBUTE_MAPPING_SCHEMA_2_0["properties"]["rules"]["items"][
    "properties"
]["local"]["items"]["properties"][
    "projects"
] = mapped.utils.PROJECTS_SCHEMA_2_0
# Use the RXT processors for schemas it extends without discarding schema
# versions registered by the installed Keystone release.
mapped.utils.IDP_ATTRIBUTE_MAPPING_SCHEMAS["1.0"] = {
    "schema": mapped.utils.IDP_ATTRIBUTE_MAPPING_SCHEMA_1_0,
    "processor": RuleProcessor,
}
mapped.utils.IDP_ATTRIBUTE_MAPPING_SCHEMAS["2.0"] = {
    "schema": mapped.utils.IDP_ATTRIBUTE_MAPPING_SCHEMA_2_0,
    "processor": RuleProcessorToHonorDomainOption,
}


class RXTv2BaseAuth(object):
    """Base class for Rackspace v2 authentication."""

    _session_pool = None

    def __init__(self):
        """Initialize the base authentication object."""

        if not self.__class__._session_pool:
            self.__class__._session_pool = self._create_session_pool()

        self.session = self.__class__._session_pool
        self.session_id = None

    def __enter__(self):
        pass

    def __exit__(self, *args, **kwargs):
        """Close the session.

        This method is used to close the session after the authentication
        method has completed.
        """

        if hasattr(self, "session") and self.session:
            self.session.close()
        LOG.debug(_("Rackspace IDP Login complete, returning to OS"))

    @classmethod
    def _create_session_pool(cls):
        """Create a reusable session with connection pooling.

        This method creates a reusable session with connection pooling and
        retry strategies. The session is configured to handle retries for
        specific HTTP status codes and to use connection pooling for
        improved performance. The session is also configured with default
        headers to ensure that requests are made with the correct user agent
        and accept headers.

        :returns: A requests.Session object with connection pooling and retry
        :rtype: requests.Session
        """

        session = requests.Session()

        # Configure retry strategy
        retry_strategy = retry.Retry(
            total=3,
            backoff_factor=0.3,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=("GET", "POST"),
        )

        # Configure adapter with connection pooling
        adapter = adapters.HTTPAdapter(
            pool_connections=16, pool_maxsize=64, max_retries=retry_strategy
        )

        session.mount("http://", adapter)
        session.mount("https://", adapter)

        # Set default headers
        session.headers.update(
            {
                "User-Agent": "keystone-rxt/1.0",
                "Accept": "application/json",
                "Connection": "keep-alive",
            }
        )

        return session

    @staticmethod
    def _normalize_flex_tenant(value, allow_bare_ddi_flex=False):
        """Normalize a Rackspace Flex tenant reference to a project name."""

        if not isinstance(value, str) or not value:
            return None

        for prefix in _flex_tenant_prefixes():
            if value.startswith(f"{prefix}:"):
                project = value.split(":", 1)[1]
                return project or None

        if allow_bare_ddi_flex and DDI_FLEX_PROJECT.match(value):
            return value

        return None

    @staticmethod
    def _ddi_flex_project(ddi):
        if DDI_FLEX_PROJECT.match(ddi):
            return ddi
        return f"{ddi}_Flex"

    @staticmethod
    def _role_parser(role_list, allow_bare_ddi_flex=False):
        """Parse the role list and return access roles and projects.

        This method will parse the role list and return a tuple containing
        the access projects and access roles. The access roles are determined
        based on the role names and the predefined RXT_ROLES mapping. If the
        role name is "admin" or ends with "user-admin", the admin roles are
        returned. Otherwise, the default roles are returned. The access
        projects are determined by normalizing Flex tenant references from the
        role tenantId.

        :param list role_list: The list of roles to be parsed.
        :returns: A tuple containing the access projects and access roles.
        :rtype: tuple
        """

        if any(
            r["name"] == "admin" or r["name"].endswith("user-admin")
            for r in role_list
        ):
            access_roles = {
                k: v["admin"]
                for k, v in RXT_ROLES.items()
                if v.get("admin") is not None
            }
        else:
            access_roles = {
                k: v["default"]
                for k, v in RXT_ROLES.items()
                if v.get("default") is not None
            }
            for role in role_list:
                role_name = role.get("name", "")
                try:
                    rxt_role, rxt_value = role_name.split(":", 1)
                except ValueError:
                    LOG.debug(
                        _("Could not parse the role name and value, skipping: %s"),
                        role,
                    )
                    continue
                else:
                    rxt_role_mapping = RXT_ROLES.get(rxt_role, dict())
                    rxt_role_mapped_value = rxt_role_mapping.get(rxt_value)
                    if rxt_role_mapped_value:
                        # NOTE(cloudnull): The compute role is mapped to the
                        #                  nova role for backwards compatibility.
                        if rxt_role == "nova":
                            access_roles["compute"] = rxt_role_mapped_value
                        access_roles[rxt_role] = rxt_role_mapped_value

        access_projects = set()
        for role in role_list:
            project_tenant = role.get("tenantId")
            project_value = RXTv2BaseAuth._normalize_flex_tenant(
                project_tenant,
                allow_bare_ddi_flex=allow_bare_ddi_flex,
            )
            if not project_value:
                continue
            access_projects.add(project_value)

        return sorted(access_projects), access_roles

    @staticmethod
    def _tenants_page(tenants_response):
        """Return one page of tenants and the link to the next page.

        The Identity API documents two shapes for a tenant collection: a
        plain array with optional sibling ``tenants_links``, and a paginated
        object holding ``values`` and ``links``. An unrecognized shape raises
        ``ValueError`` so the caller can fail closed rather than treat an
        unreadable page as an empty one.

        :param dict tenants_response: A JSON response from GET /v2.0/tenants.
        :returns: A tuple of the tenant list and the next page URL or None.
        :rtype: tuple
        """

        tenants = tenants_response.get("tenants")
        if isinstance(tenants, dict):
            values = tenants.get("values", [])
            links = tenants.get("links", [])
        elif isinstance(tenants, list):
            values = tenants
            links = tenants_response.get("tenants_links", [])
        else:
            raise ValueError(
                f"unsupported tenants collection: {type(tenants).__name__}"
            )

        if not isinstance(values, list):
            raise ValueError(
                f"unsupported tenants page: {type(values).__name__}"
            )

        next_url = None
        for link in links or []:
            if isinstance(link, dict) and link.get("rel") == "next":
                next_url = link.get("href")
                break

        return values, next_url

    @staticmethod
    def _parse_enabled_tenants(tenants, allow_bare_ddi_flex=False):
        """Return the enabled tenant IDs from tenant records.

        Tenants that are disabled, or missing from the collection entirely,
        are not included.

        Flex tenant IDs in the response can use the format
        "os_flex:<project>" or "os_flex_mrr:<project>", while role-derived
        access_projects contain bare project names. Some tenant responses also
        expose the project as the tenant name, for example "123456_Flex".
        This method normalizes all supported Flex forms to the project name
        used by the mapping.

        :param list tenants: Tenant records from GET /v2.0/tenants.
        :returns: A set of enabled tenant IDs or normalized Flex project names.
        :rtype: set
        """

        enabled_tenants = set()
        for tenant in tenants:
            if not tenant["enabled"]:
                continue
            tenant_id = tenant["id"]
            enabled_tenants.add(
                RXTv2BaseAuth._normalize_flex_tenant(
                    tenant_id,
                    allow_bare_ddi_flex=allow_bare_ddi_flex,
                )
                or tenant_id
            )
            tenant_name = tenant.get("name")
            tenant_project = RXTv2BaseAuth._normalize_flex_tenant(
                tenant_name,
                allow_bare_ddi_flex=allow_bare_ddi_flex,
            )
            if tenant_project:
                enabled_tenants.add(tenant_project)
        return enabled_tenants

    @staticmethod
    def _filter_projects_by_enabled_tenants(access_projects, enabled_tenants):
        """Filter access projects to only include enabled tenants.

        Cross-checks the role-derived candidate projects against the set of
        enabled tenants from the IdP. Projects are kept only if they appear
        in the enabled tenants set.

        :param list access_projects: List of project IDs derived from roles.
        :param set enabled_tenants: Set of enabled tenant IDs from /v2.0/tenants.
        :returns: Filtered list of project IDs that are enabled.
        :rtype: list
        """

        filtered = [p for p in access_projects if p in enabled_tenants]
        removed = set(access_projects) - set(filtered)
        if removed:
            LOG.info(
                _("Filtered out disabled/missing Flex tenants: %s"),
                sorted(removed),
            )
        return filtered

    def _fetch_enabled_tenants(
        self, ddi, token, allow_bare_ddi_flex=False
    ):
        """Fetch the complete list of enabled tenants from the IdP.

        Calls GET /v2.0/tenants using the authenticated user's token and
        follows pagination links until the collection is exhausted.

        ``apply_rcn_roles`` is requested so this collection covers the same
        tenants as the effective-roles lookup, which always reports RCN
        assignments. Without it the two views disagree and RCN-reachable Flex
        tenants are treated as missing.

        Returns None unless the whole collection was read, so a partial view
        is never mistaken for the user's complete tenant state.

        :param str ddi: The DDI used to determine the auth URL.
        :param str token: The auth token for the authenticated user.
        :returns: A set of enabled tenant IDs, or None if the collection could
                  not be read in full.
        :rtype: set or None
        """

        tenants_url = urlparse.urljoin(
            self._return_auth_url(ddi=ddi),
            "v2.0/tenants?apply_rcn_roles=true",
        )
        try:
            return self._collect_enabled_tenants(
                tenants_url,
                token,
                allow_bare_ddi_flex=allow_bare_ddi_flex,
            )
        except requests.Timeout:
            LOG.warning(_("Timeout fetching tenants list"))
            return None
        except requests.ConnectionError:
            LOG.warning(_("Connection error fetching tenants list"))
            return None
        except requests.HTTPError as e:
            LOG.warning(_("HTTP error fetching tenants list: %s"), e)
            return None
        except requests.RequestException as e:
            LOG.warning(_("Request error fetching tenants list: %s"), e)
            return None
        except (ValueError, KeyError) as e:
            LOG.warning(_("Error parsing tenants response: %s"), e)
            return None

    def _collect_enabled_tenants(
        self, url, token, allow_bare_ddi_flex=False
    ):
        """Collect enabled tenant IDs across every page of a collection.

        :param str url: The first page of the tenant collection.
        :param str token: The auth token for the authenticated user.
        :returns: A set of enabled tenant IDs.
        :rtype: set
        :raises ValueError: If a page cannot be parsed or the collection does
            not terminate within the supported number of pages.
        """

        enabled_tenants = set()
        seen_urls = set()
        next_url = url
        for _page in range(TENANT_PAGE_LIMIT):
            if next_url in seen_urls:
                raise ValueError(f"tenant pagination repeated page: {next_url}")
            seen_urls.add(next_url)

            LOG.debug(_("Fetching tenants from: %s"), next_url)
            r = self.session.get(
                next_url,
                timeout=REQUEST_TIMEOUT,
                headers={"X-Auth-Token": token},
            )
            r.raise_for_status()
            tenants_response = r.json()
            LOG.debug(_("Tenants response: %s"), tenants_response)

            tenants, next_url = self._tenants_page(tenants_response)
            enabled_tenants.update(
                self._parse_enabled_tenants(
                    tenants,
                    allow_bare_ddi_flex=allow_bare_ddi_flex,
                )
            )
            if not next_url:
                return enabled_tenants

        raise ValueError(
            f"tenant pagination exceeded {TENANT_PAGE_LIMIT} pages"
        )

    @staticmethod
    def _return_auth_url(ddi):
        """Return the Rackspace authentication URL.

        Inspect the ddi and return the correct Rackspace authentication URL.
        If the ddi is not provided, the method will return the REMOTE_AUTH_URL
        from the Flask request environment.

        :param str ddi: The user ID to be used for determining the auth URL.
        :type ddi: int, str
        :returns: The Rackspace authentication URL.
        :rtype: str
        """

        remote_auth_url = flask.request.environ.get("REMOTE_AUTH_URL", "")
        if (
            remote_auth_url.startswith("http")
            and "rackspacecloud" in remote_auth_url
        ):
            LOG.debug(
                _("Using REMOTE_AUTH_URL from Flask request environment: %s"),
                remote_auth_url,
            )
            return remote_auth_url

        if ddi is None:
            return remote_auth_url

        ddi_str = str(ddi)
        if not ddi_str:
            raise ValueError(_("DDI cannot be empty"))

        if ddi_str.startswith(UK_DDI_PREFIX):
            return RACKSPACE_UK_IDENTITY_URL
        else:
            return RACKSPACE_US_IDENTITY_URL

    @staticmethod
    def _ensure_user_enabled(response_data):
        """Ensure a Rackspace-authenticated Keystone user is enabled.

        :param dict response_data: Mapped authentication response containing
                                   the Keystone user ID.
        """
        user_id = response_data["user_id"]
        user_ref = PROVIDERS.identity_api.get_user(user_id)
        if user_ref.get("enabled", True):
            return

        PROVIDERS.identity_api.update_user(user_id, {"enabled": True})
        LOG.info(
            _(
                "Re-enabled Keystone user [%s] after successful "
                "Rackspace authentication."
            ),
            user_id,
        )

    def _return_auth_handler(
        self,
        status=True,
        response_body=None,
        response_data=None,
        reenable_user=False,
    ):
        """Return the auth handler response.

        Using the provided auth payload, return the auth handler response.
        This will work for both scoped and unscoped tokens.

        :param bool reenable_user: Whether fresh Rackspace authentication may
                                   re-enable the mapped Keystone user.
        """

        if status is True:
            if "id" in self.auth_payload:
                token_ref = PROVIDERS.token_provider_api.validate_token(
                    self.auth_payload["id"]
                )
                response_data = mapped.handle_scoped_token(
                    token_ref,
                    PROVIDERS.federation_api,
                    PROVIDERS.identity_api,
                )
            else:
                response_data = mapped.handle_unscoped_token(
                    self.auth_payload,
                    PROVIDERS.resource_api,
                    PROVIDERS.federation_api,
                    PROVIDERS.identity_api,
                    PROVIDERS.assignment_api,
                    PROVIDERS.role_api,
                )
                # Rackspace Identity is authoritative for RXT user enablement
                # only after a current upstream authentication succeeds.
                if reenable_user:
                    self._ensure_user_enabled(response_data)

        return base.AuthHandlerResponse(
            status=status,
            response_body=response_body,
            response_data=response_data,
        )

    def _return_rxt_roles(
        self, uid, ddi, token, allow_bare_ddi_flex=False
    ):
        """Authenticate using the Rackspace Identity API.

        This method is used to query the Rackspace role assigment API.
        The method will return an auth handler responce.

        The response will contain the role assignments for the user
        and the roles that are available to the user. The response will
        look like the following:
        >>> {
        ...   "RAX-AUTH:roleAssignments": {
        ...     "tenantAssignments": [
        ...       {
        ...         "onRoleName": "identity:user-admin",
        ...         "sources": [
        ...           {
        ...             "sourceId": "12345678901234567890",
        ...             "sourceType": "USER",
        ...             "forTenants": [
        ...               "MossoCloudFS_1234567890",
        ...               "os_flex:00000000-0000-0000-0000-000000000000",
        ...               "1234567890"
        ...             ],
        ...             "assignmentType": "DOMAIN"
        ...           }
        ...         ],
        ...         "forTenants": [
        ...           "MossoCloudFS_1234567890",
        ...           "os_flex:00000000-0000-0000-0000-000000000000",
        ...           "1234567890"
        ...         ],
        ...         "onRole": "3"
        ...       }
        ...     ]
        ...   }

        The roles names will be assigned to projects based on the `forTenants`
        property.

        :param str uid: The user ID to be used for the authentication.
        :param dict ddi: The DDI to be used for the authentication.
        :param str token: The token to be used for the authentication.
        :returns: A tuple containing the access projects, the roles that are
                  available to the user, and whether Rackspace Identity
                  returned a complete role and tenant view. Only a complete
                  view permits revoking stale project-role grants.
        :rtype: tuple
        :raises keystone.exception.Unauthorized: If the Rackspace Identity API
            returns an error or the user is not authorized.
        """

        # The cache key is versioned because the cached value carries the
        # completeness flag and depends on the configured role attributes and
        # whether bare DDI Flex project names are allowed.
        role_attributes = ",".join(
            keystone.conf.CONF.rackspace.role_attribute
        )
        bare_ddi_flex = "1" if allow_bare_ddi_flex else "0"
        role_cache_key = hashlib.shake_256(
            f"v4-{uid}-{ddi}-{role_attributes}-{bare_ddi_flex}".encode(
                "utf-8"
            )
        ).hexdigest(length=16)
        cached_roles = RXT_ROLE_CACHE.get(role_cache_key)
        if cached_roles:
            LOG.info(_("Using cached role assignments for user: %s"), uid)
            return cached_roles

        try:
            auth_url = urlparse.urljoin(
                self._return_auth_url(ddi=ddi),
                f"v2.0/users/{uid}/RAX-AUTH/roles",
            )
            LOG.debug(_("Using Rackspace Authentication URL: %s"), auth_url)
            r = self.session.get(
                auth_url,
                timeout=REQUEST_TIMEOUT,
                headers={"X-Auth-Token": token},
            )
            r.raise_for_status()
            role_assignment = r.json()

            LOG.debug(
                _("Rackspace Role Assignments: %s"),
                role_assignment,
            )

            role_list = list()
            for assignment in role_assignment["RAX-AUTH:roleAssignments"][
                "tenantAssignments"
            ]:
                for source in assignment["sources"]:
                    for tenant in source.get("forTenants", list()):
                        if self._normalize_flex_tenant(
                            tenant,
                            allow_bare_ddi_flex=allow_bare_ddi_flex,
                        ):
                            role_list.append(
                                dict(
                                    name=assignment["onRoleName"],
                                    tenantId=tenant,
                                )
                            )
            LOG.debug(
                _("Assembled Role List: %s"),
                role_list,
            )
        except requests.Timeout:
            LOG.error(_("Timeout retrieving roles for user %s"), uid)
            raise exception.Unauthorized(_("Request timeout"))
        except requests.ConnectionError:
            LOG.error(_("Connection error for user %s"), uid)
            raise exception.Unauthorized(_("Network error"))
        except requests.HTTPError as e:
            LOG.error(_("HTTP error retrieving roles for user %s: %s"), uid, e)
            raise exception.Unauthorized(
                _("Failed to authenticate using the Rackspace Identity API")
            )
        except requests.RequestException as e:
            LOG.error(
                _("Request error retrieving roles for user %s: %s"), uid, e
            )
            raise exception.Unauthorized(
                _("Network error communicating with Rackspace Identity API")
            )
        except ValueError as e:
            LOG.error(_("Value error during role parsing: %s"), e)
            raise exception.Unauthorized(
                _("Failed to parse role data from Rackspace Identity API")
            )
        except KeyError as e:
            LOG.error(_("Key error: %s"), e)
            raise exception.Unauthorized(_("Invalid role assignment format"))
        else:
            access_projects, access_roles = self._role_parser(
                role_list=role_list,
                allow_bare_ddi_flex=allow_bare_ddi_flex,
            )
            LOG.debug(
                _("Parsed Role Assignments (before tenant filter): projects=%s, roles=%s"),
                access_projects,
                access_roles,
            )

            # Filter access_projects by enabled tenants from /v2.0/tenants
            enabled_tenants = self._fetch_enabled_tenants(
                ddi=ddi,
                token=token,
                allow_bare_ddi_flex=allow_bare_ddi_flex,
            )
            # The role and tenant lookups both succeeded, so the projected
            # access represents the user's complete Rackspace Identity state
            # and stale project-role grants may be revoked.
            roles_authoritative = enabled_tenants is not None
            if enabled_tenants is not None:
                access_projects = self._filter_projects_by_enabled_tenants(
                    access_projects, enabled_tenants
                )
                LOG.debug(
                    _("Filtered access projects by enabled tenants: %s"),
                    access_projects,
                )
            else:
                # Fail closed: if we cannot verify tenant status, reject all
                # role-derived Flex projects to avoid projecting disabled tenants
                LOG.warning(
                    _(
                        "Could not fetch tenant list from IdP; "
                        "failing closed by rejecting role-derived Flex projects"
                    )
                )
                access_projects = []

            result = (access_projects, access_roles, roles_authoritative)
            LOG.debug(
                _("Final Role Assignments: %s"),
                result,
            )
            RXT_ROLE_CACHE.set(role_cache_key, result)
            return result


class RXTv2Credentials(RXTv2BaseAuth):
    """Return an authenticate object based on the provided auth payload.

    Check the value type of the provided auth payload and determine the
    correct authentication method.
    """

    hash_types = [r"^[a-fA-F0-9]{%s}$" % i for i in [32, 40, 64]]
    rxt_auth_payload = None
    rxt_headers = dict()

    def __init__(self, auth_payload):
        """Initialize the RXTv2Credentials object.

        This method is used to initialize the RXTv2Credentials object. The
        method will hash the auth payload and username for use in caching
        and session headers.

        :param dict auth_payload: The auth payload to be used for authentication.
        """

        super(RXTv2Credentials, self).__init__()

        self.auth_payload = auth_payload
        self.hashed_auth_payload = hashlib.shake_256(
            json.dumps(self.auth_payload, sort_keys=True).encode("utf-8")
        ).hexdigest(length=16)
        self.hashed_auth_user = hashlib.shake_256(
            self._username.encode("utf-8")
        ).hexdigest(length=16)
        self.session_id = self._sessionID

    @property
    def _sessionID(self):
        """Return a parsed sessionID property.

        This property is used to return the sessionID from the session header.
        The property will first check the local cache for the sessionID and
        then the environmental variable. If the sessionID is not found in
        either location the property will return None.

        :returns: The sessionID from the session header.
        :rtype: str or None
        """

        session_id = RXT_SESSION_CACHE.get(self.hashed_auth_user)
        if session_id:
            LOG.debug(_("Using cached Rackspace Session header"))
            return session_id

        session_id = flask.request.environ.get("RXT_SessionID")
        if session_id:
            LOG.debug(_("Using environmental Rackspace Session header"))
            return session_id

    @property
    def _username(self):
        """Return a parsed username property.

        This property is used to return the username from the auth payload.

        :returns: The username from the auth payload.
        :rtype: str
        """

        try:
            return self.auth_payload["user"]["name"]
        except KeyError:
            try:
                return self.auth_payload["user"]["username"]
            except KeyError:
                raise exception.Unauthorized(
                    _("The authentication payload is missing the name")
                )

    @staticmethod
    def _return_session_id(session_header):
        """Return the sessionID from the session header.

        Using the provided session header, return the sessionID from the
        session header if it exists.

        :param str session_header: The session header to be parsed.
        :returns: The sessionID from the session header.
        :rtype: str or None
        """

        try:
            return SESSION_ID_REGEX.findall(session_header).pop()
        except IndexError:
            raise exception.AuthPluginException(
                _("Could not parse the Rackspace Session header for sessionId")
            )

    def _set_session_id(self, session_header):
        """Set the sessionID from the session header into the local cache.

        Using the provided session header, return the sessionID from the
        session header if it exists.

        :param str session_header: The session header to be parsed.
        :returns: The sessionID from the session header.
        :rtype: str or None
        """

        session_id = self._return_session_id(session_header=session_header)
        if session_id:
            RXT_SESSION_CACHE.set(
                self.hashed_auth_user,
                session_id,
            )
            flask.request.environ["RXT_SessionID"] = session_id

    def _set_federation_env(
        self,
        username=None,
        email=None,
        domain_id=None,
        tenant_name=None,
        tenant_id=None,
        org_person_type=None,
        roles_authoritative=False,
    ):
        """Set the federation environment variables.

        Set the federation environment variables based on the provided
        parameters. If the parameters are not provided the environment
        variables will not be set.

        :param str username: The username to be set in the environment.
        :param str email: The email to be set in the environment.
        :param str domain_id: The domain_id to be set in the environment.
        :param str tenant_name: The tenant_name to be set in the environment.
        :param str tenant_id: The tenant_id to be set in the environment.
        :param str org_person_type: The org_person_type to be set in the
                                    environment.
        :param bool roles_authoritative: Whether Rackspace Identity returned a
                                         complete role and tenant view, which
                                         permits revoking stale grants.
        """

        if username:
            flask.request.environ["RXT_UserName"] = username
        if email:
            flask.request.environ["RXT_Email"] = email
        if domain_id:
            flask.request.environ["RXT_DomainID"] = domain_id
        if tenant_name:
            flask.request.environ["RXT_TenantName"] = tenant_name
        if tenant_id:
            flask.request.environ["RXT_TenantID"] = tenant_id
        if org_person_type:
            flask.request.environ["RXT_orgPersonType"] = org_person_type
        flask.request.environ[RXT_RECONCILE_ROLES_ENV] = (
            "true" if roles_authoritative else "false"
        )

    def _parse_service_catalog(self, service_catalog):
        """Parse the Rackspace Service Catalog and set the environment variables.

        We're parsing the Rackspace Service Catalog and setting the federation
        environment variables. If there's an error parsing the service catalog
        the method will deny access.
        """

        try:
            access_user = service_catalog["access"]["user"]
            access_token = service_catalog["access"]["token"]
            access_tenant_id = access_token["tenant"]["id"]
            (
                access_projects,
                access_roles,
                roles_authoritative,
            ) = self._return_rxt_roles(
                uid=access_user["id"],
                ddi=access_tenant_id,
                token=access_token["id"],
            )
            ddi_flex_project = self._ddi_flex_project(access_tenant_id)
            if ddi_flex_project not in access_projects:
                access_projects.append(ddi_flex_project)

            # Drop blank tenant names so they do not map to an empty project
            # name, which the attribute-mapping schema rejects.
            access_projects = [
                p for p in access_projects if p and p.strip()
            ]

            if len(access_projects) < 1:
                raise exception.Unauthorized(
                    _(
                        "User does not have the required role"
                        " attribute to continue."
                    )
                )
            LOG.debug(
                _("Access Roles Set for user %s: %s"),
                access_user["name"],
                access_roles,
            )
            tenant_ids = ";".join(access_projects)
            self._set_federation_env(
                username=access_user["name"],
                email=access_user["email"],
                domain_id=access_user["RAX-AUTH:domainId"],
                tenant_name=tenant_ids,
                tenant_id=tenant_ids,
                org_person_type=";".join(set(access_roles.values())),
                roles_authoritative=roles_authoritative,
            )
        except (KeyError, TypeError, ValueError) as e:
            LOG.error(
                _("Failed to parse the Rackspace Service Catalog: %s"), e
            )
            raise exception.Unauthorized(
                _("Could not parse the Rackspace Service Catalog for access")
            )
        except requests.RequestException as e:
            LOG.error(_("Network error during role retrieval: %s"), e)
            raise exception.Unauthorized(
                _("Failed to communicate with Rackspace Identity API")
            )

    def get_rxt_auth(self, auth_data, auth_type):
        """Authenticate using the Rackspace Identity API.

        Internal method used to authenticate using the Rackspace Identity API.
        The method will return True if the Rackspace Identity API returns a
        boolean. The boolean informs the main auth method if the user is
        attempting to use rackspace MFA.

        :param dict auth_data: The auth data to be used for authentication.
        :param str auth_type: The auth type to be used for authentication.
        :returns: True if the Rackspace Identity API returns a boolean.
        :rtype: bool
        """

        service_catalog = RXT_SERVICE_CACHE.get(self.hashed_auth_payload)
        self.auth_payload["identity_provider"] = "rackspace"
        self.auth_payload["protocol"] = "rackspace"

        if service_catalog:
            try:
                expires = service_catalog["access"]["token"]["expires"]
            except KeyError:
                LOG.debug(
                    _("Rackspace service catalog is invalid, running cleanup.")
                )
                RXT_SERVICE_CACHE.delete(self.hashed_auth_payload)
            else:
                token_expire = parser.parse(expires)
                if token_expire > datetime.now(token_expire.tzinfo):
                    LOG.debug(
                        _(
                            "Rackspace Identity authentication cache hit "
                            "auth_type=%s"
                        ),
                        auth_type,
                    )
                    self._parse_service_catalog(
                        service_catalog=service_catalog
                    )
                    return self._return_auth_handler()
                else:
                    LOG.debug(
                        _(
                            "Rackspace service catalog is expired, running cleanup."
                        )
                    )
                    RXT_SERVICE_CACHE.delete(self.hashed_auth_payload)

        if auth_type == "passwordCredentials" and self.session_id:
            LOG.debug(
                _(
                    "Rackspace Identity authentication cache hit "
                    "auth_type=%s cache=session"
                ),
                auth_type,
            )
            return self._return_auth_handler(status=False)

        LOG.info(
            _(
                "Rackspace Identity authentication request started "
                "auth_type=%s cache=miss"
            ),
            auth_type,
        )
        started_at = time.monotonic()
        try:
            r = self.session.post(
                urlparse.urljoin(RACKSPACE_US_IDENTITY_URL, "v2.0/tokens"),
                timeout=REQUEST_TIMEOUT,
                json=auth_data,
                headers=self.rxt_headers,
            )
        except requests.RequestException as exc:
            elapsed_ms = round((time.monotonic() - started_at) * 1000)
            LOG.warning(
                _(
                    "Rackspace Identity authentication request failed "
                    "auth_type=%s exception=%s elapsed_ms=%d"
                ),
                auth_type,
                exc.__class__.__name__,
                elapsed_ms,
            )
            raise

        elapsed_ms = round((time.monotonic() - started_at) * 1000)
        upstream_request_id = _upstream_request_id(r)
        is_mfa_challenge = (
            r.status_code == 401 and "WWW-Authenticate" in r.headers
        )
        response_logger = (
            LOG.info
            if r.status_code < 400 or is_mfa_challenge
            else LOG.warning
        )
        response_logger(
            _(
                "Rackspace Identity authentication response "
                "auth_type=%s status=%d upstream_request_id=%s "
                "elapsed_ms=%d"
            ),
            auth_type,
            r.status_code,
            upstream_request_id,
            elapsed_ms,
        )
        if is_mfa_challenge:
            LOG.debug(_("Caching Rackspace session header"))
            self._set_session_id(session_header=r.headers["WWW-Authenticate"])
            return self._return_auth_handler(status=False)
        else:
            r.raise_for_status()
            service_catalog = r.json()
            self._parse_service_catalog(service_catalog=service_catalog)
            LOG.debug(_("Caching Rackspace service catalog"))
            RXT_SERVICE_CACHE.set(self.hashed_auth_payload, service_catalog)
            return self._return_auth_handler(reenable_user=True)


class RXPWAuth(RXTv2Credentials):
    """Rackspace Password Authentication."""

    def __enter__(self):
        """Return the correct authentication method.

        This method is used to return the authentication method which is
        evaluating the password parameter in the auth payload. If the
        password is a valid `hash_types` then the auth method is first
        apiKeyCredentials, otherwise the passwordCredentials will be used.
        """

        LOG.debug(_("Rackspace IDP Login started"))
        for hash_type in self.hash_types:
            if re.match(hash_type, self._password) is not None:
                self.rxt_auth_payload = self.apiKeyCredentials
                break

        if not self.rxt_auth_payload:
            self.rxt_auth_payload = self.passwordCredentials

        return self

    @property
    def _password(self):
        """Return a parsed password property.

        This property is used to return the password from the auth payload.

        :returns: The password from the auth payload.
        :rtype: str
        """

        try:
            return self.auth_payload["user"]["password"]
        except KeyError:
            raise exception.Unauthorized(
                _("The authentication payload is missing the password")
            )

    @property
    def apiKeyCredentials(self):
        """Return the API type.

        This method is used to return the apiKeyCredentials auth payload.

        :returns: The apiKeyCredentials auth payload.
        :rtype: tuple
        """

        LOG.debug(_("Using api key auth payload"))
        return "apiKeyCredentials", {
            "auth": {
                "RAX-KSKEY:apiKeyCredentials": {
                    "username": self._username,
                    "apiKey": self._password,
                }
            }
        }

    @property
    def passwordCredentials(self):
        """Return the Password type.

        This method is used to return the passwordCredentials auth payload.

        :returns: The passwordCredentials auth payload.
        :rtype: tuple
        """

        LOG.debug(_("Using password auth payload"))
        return "passwordCredentials", {
            "auth": {
                "passwordCredentials": {
                    "username": self._username,
                    "password": self._password,
                }
            }
        }

    def rxt_auth(self):
        """Authenticate using the Rackspace Identity API.

        This method is used to authenticate using the Rackspace Identity API.
        The method will return an auth handler response.

        > In the event of a failure when using the apiKeyCredentials auth
          method, the method will attempt to re-authenticate using the
          passwordCredentials auth method.

        :returns: An auth handler response if the Rackspace Identity API
                  returns a boolean
        :rtype: keystone.auth.plugins.base.AuthHandlerResponse
        """

        try:
            auth_type, auth_data = self.rxt_auth_payload
            return self.get_rxt_auth(auth_data=auth_data, auth_type=auth_type)
        except requests.Timeout:
            LOG.error(_("Timeout while authenticating"))
            raise exception.Unauthorized(_("Request timeout"))
        except requests.ConnectionError:
            LOG.error(_("Connection error while authenticating"))
            raise exception.Unauthorized(_("Network error"))
        except requests.HTTPError:
            if auth_type == "apiKeyCredentials":
                self.rxt_auth_payload = self.passwordCredentials
                LOG.debug(
                    _(
                        "Attempting to re-authenticate using passwordCredentials"
                    )
                )
                return self.rxt_auth()

            raise exception.Unauthorized(
                _("Failed to authenticate using the Rackspace Identity API")
            )


class RXTTOTPAuth(RXTv2Credentials):
    """Rackspace TOTP Authentication."""

    def __enter__(self):
        """Return the correct authentication method.

        This method is used to return the authentication method which is
        evaluating the password parameter in the auth payload. If the
        password is a valid `hash_types` then the auth method is first
        apiKeyCredentials, otherwise the passwordCredentials will be used.
        """

        LOG.debug(_("Rackspace IDP Login started for TOTP"))
        if not self._passcode and not self.session_id:
            raise exception.Unauthorized(
                _("Missing passcode or sessionID for TOTP, aborting.")
            )

        self.rxt_auth_payload = self.passcodeCredentials
        self.rxt_headers["X-SessionId"] = self.session_id

        return self

    @property
    def _passcode(self):
        """Return a parsed passcode property.

        This property is used to return the passcode from the auth payload.

        :returns: The passcode from the auth payload.
        :rtype: str or None
        """

        try:
            return self.auth_payload["user"]["passcode"]
        except KeyError:
            return None

    @property
    def passcodeCredentials(self):
        """Return the Passcode type.

        This method is used to return the passcodeCredentials auth payload.

        :returns: The passcodeCredentials auth payload.
        :rtype: tuple
        """

        LOG.debug(_("Using passcode auth payload"))
        return "passcodeCredentials", {
            "auth": {
                "RAX-AUTH:passcodeCredentials": {
                    "passcode": self._passcode,
                }
            }
        }

    def rxt_auth(self):
        """Authenticate using the Rackspace Identity API.

        This method is used to authenticate using the Rackspace Identity API.
        The method will return an auth handler response.

        :returns: An auth handler response if the Rackspace Identity API
                  returns a boolean
        :rtype: keystone.auth.plugins.base.AuthHandlerResponse
        """

        try:
            auth_type, auth_data = self.rxt_auth_payload
            return self.get_rxt_auth(auth_data=auth_data, auth_type=auth_type)
        except requests.HTTPError:
            raise exception.Unauthorized(
                _("Failed to authenticate using the Rackspace Identity API")
            )


class RXTSAMLAuth(RXTv2BaseAuth):
    """Rackspace TOTP Authentication."""

    def __init__(self, auth_payload):
        """Initialize the RXTv2Credentials object.

        This method is used to initialize the RXTv2Credentials object. The
        method will hash the auth payload and username for use in caching
        and session headers.

        :param dict auth_payload: The auth payload to be used for authentication.
        """

        super(RXTSAMLAuth, self).__init__()

        self.auth_payload = auth_payload

    def __enter__(self):
        """Return the correct authentication method.

        This method is used to return the authentication method which is
        evaluating the SAML assertion in the auth payload.
        """

        LOG.debug(_("Rackspace IDP Login started for SAML"))
        return self

    def rxt_auth(self, auth_payload=None):
        """Authenticate using the Rackspace Identity API.

        The roles names will be assigned to projects based on the `forTenants`
        property.

        :param dict auth_payload: The auth payload to be used for authentication.
        :returns: An auth handler response if the Rackspace Identity API
                  returns a boolean
        :rtype: keystone.auth.plugins.base.AuthHandlerResponse
        """

        LOG.debug(_("Rackspace IDP SAML2 Login started"))

        try:
            ddi = flask.request.environ["REMOTE_DDI"]
            (
                access_projects,
                access_roles,
                roles_authoritative,
            ) = self._return_rxt_roles(
                uid=flask.request.environ["uid"],
                ddi=ddi,
                token=flask.request.environ["REMOTE_AUTH_TOKEN"],
            )
            # Without projects the mapping receives an empty project name,
            # which every affected user resolves to one shared project.
            if len(access_projects) < 1:
                raise exception.Unauthorized(
                    _(
                        "User does not have the required role"
                        " attribute to continue."
                    )
                )

            # Drop blank tenant names so they do not map to an empty project
            # name, which the attribute-mapping schema rejects.
            access_projects = [
                p for p in access_projects if p and p.strip()
            ]
            if len(access_projects) < 1:
                raise exception.Unauthorized(
                    _(
                        "User does not have the required role"
                        " attribute to continue."
                    )
                )

            flask.request.environ["REMOTE_PROJECTS"] = ";".join(
                access_projects
            )
            flask.request.environ["RXT_orgPersonType"] = ";".join(
                set(access_roles.values())
            )
            flask.request.environ[RXT_RECONCILE_ROLES_ENV] = (
                "true" if roles_authoritative else "false"
            )
        except (ValueError, requests.HTTPError):
            raise exception.Unauthorized(
                _("Failed to authenticate using the Rackspace Identity API")
            )
        else:
            return self._return_auth_handler(
                status=True, reenable_user=True
            )


class RXTPassword(password.Password):
    """Rackspace Authentication.

    This class is used to authenticate using the Rackspace Identity API
    with a username and password. The class will attempt to authenticate
    using the Rackspace Identity API with the provided auth payload.
    """

    def authenticate(self, auth_payload):
        """Return a signed request with an access key into a keystone token."""

        try:
            assert (
                auth_payload["user"]["domain"]["name"]
                == "rackspace_cloud_domain"
            )
        except (KeyError, AssertionError):
            LOG.debug(_("Using OS Password Authentication"))
            return super(RXTPassword, self).authenticate(auth_payload)
        else:
            LOG.debug(_("Using Rackspace Global Authentication"))
            with RXPWAuth(auth_payload=auth_payload) as rxt:
                return rxt.rxt_auth()


class RXTTOTP(totp.TOTP):
    """Rackspace TOTP Authentication.

    This class is used to authenticate using the Rackspace Identity API
    with TOTP. The class will attempt to authenticate using the Rackspace
    Identity API with the provided MFA auth payload.
    """

    def authenticate(self, auth_payload):
        """Return a signed request with an access key into a keystone token."""

        try:
            assert (
                auth_payload["user"]["domain"]["name"]
                == "rackspace_cloud_domain"
            )
        except (KeyError, AssertionError):
            LOG.debug(_("Using OS TOTP Authentication"))
            return super(RXTTOTP, self).authenticate(auth_payload)
        else:
            LOG.debug(_("Using Rackspace Global Authentication TOTP"))
            with RXTTOTPAuth(auth_payload=auth_payload) as rxt:
                return rxt.rxt_auth()


class RXTSAML2(mapped.Mapped):
    """Rackspace SAML Authentication.

    This class is used to authenticate using the Rackspace Identity API
    with SAML. The class will attempt to authenticate using the Rackspace
    Identity API with the provided MFA auth payload.
    """

    def authenticate(self, auth_payload):
        """Return a signed request with an access key into a keystone token."""

        try:
            assert auth_payload["identity_provider"] == "Rackspace-Federation"
        except (KeyError, AssertionError):
            LOG.debug(_("Using OS SAML Authentication"))
            return super(RXTSAML2, self).authenticate(auth_payload)
        else:
            if "id" in auth_payload:
                LOG.debug(_("Using Scoped Token Normally"))
                return base.AuthHandlerResponse(
                    status=True,
                    response_body=None,
                    response_data=mapped.handle_scoped_token(
                        self._get_token_ref(auth_payload),
                        PROVIDERS.federation_api,
                        PROVIDERS.identity_api,
                    ),
                )
            else:
                LOG.debug(
                    _("Using Rackspace Global Authentication via OS SAML")
                )
                with RXTSAMLAuth(auth_payload=auth_payload) as rxt:
                    return rxt.rxt_auth()
