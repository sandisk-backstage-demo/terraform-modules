package main

import rego.v1

# Tag guardrail (guide Phase 4 step 2, values from 3.5 / limits.json).
# Applies to every resource being created or updated whose change.after.tags_all
# is an object (i.e. taggable resources):
# 1. every tag in data.required_tags is present and not empty;
# 2. tags with a list in data.allowed_tag_values use one of those values;
# 3. tags with a regex in data.tag_value_patterns match it.

tags_resources contains rc if {
	some rc in changed_resources
	is_object(after(rc).tags_all)
}

deny contains msg if {
	some rc in tags_resources
	some tag in data.required_tags
	not tags_has_value(after(rc).tags_all, tag)
	msg := format_msg(rc, sprintf("required tag %q is missing", [tag]), data.required_tags)
}

deny contains msg if {
	some rc in tags_resources
	some tag, allowed in data.allowed_tag_values
	value := after(rc).tags_all[tag]
	tags_has_value(after(rc).tags_all, tag)
	not in_list(value, allowed)
	msg := format_msg(rc, sprintf("tag %s value %q is not approved", [tag, value]), allowed)
}

deny contains msg if {
	some rc in tags_resources
	some tag, pattern in data.tag_value_patterns
	value := after(rc).tags_all[tag]
	tags_has_value(after(rc).tags_all, tag)
	not regex.match(pattern, value)
	msg := format_msg(rc, sprintf("tag %s value %q does not match the required pattern", [tag, value]), [pattern])
}

# tags_has_value(tags, tag) is true when tag is set to a non-empty string.
tags_has_value(tags, tag) if {
	value := tags[tag]
	is_string(value)
	trim_space(value) != ""
}
