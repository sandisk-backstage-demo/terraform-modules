package main

import rego.v1

# Region guardrail (guide Phase 4 step 2, value from 3.4 / limits.json).
# 1. Every aws provider block with a constant region must use data.approved_region.
# 2. Any resource being created or updated whose change.after.region is set
#    (AWS provider 6 per-resource region) must use data.approved_region.

deny contains msg if {
	some key, provider in input.configuration.provider_config
	provider.name == "aws"
	region := provider.expressions.region.constant_value
	region != data.approved_region
	msg := sprintf("provider.%s: region %q is not approved. Allowed: %s", [key, region, data.approved_region])
}

deny contains msg if {
	some rc in changed_resources
	region := after(rc).region
	is_string(region)
	region != data.approved_region
	msg := format_msg(rc, sprintf("region %q is not approved", [region]), [data.approved_region])
}
