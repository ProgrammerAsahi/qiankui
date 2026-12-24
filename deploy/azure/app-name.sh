# shellcheck shell=bash
# Sourced by the other scripts in this directory; not meant to be run.
#
# relay_app_name BASE_NAME RESOURCE_GROUP REGION_SLUG
#
# Prints the name of the relay Container App deployed in a region, or nothing
# if there is none. The name is looked up instead of computed because it is
# configurable, and because deployments that predate that setting keep theirs.
relay_app_name() {
  local names
  names="$(az containerapp list \
    --resource-group "$2" \
    --query "[?name=='$1-relay-$3' || (tags.project=='$1' && tags.region=='$3')].name" \
    --output tsv)" || return 1
  if [[ "$names" == *$'\n'* ]]; then
    printf 'More than one relay Container App found in %s:\n%s\n' "$2" "$names" >&2
    return 1
  fi
  printf '%s' "$names"
}
