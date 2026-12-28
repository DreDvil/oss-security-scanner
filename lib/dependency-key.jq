# Merge and --compare must agree on what constitutes one affected component.
# Preserve package/version spelling for display. Only a numeric version can
# lose the leading v, so labels like "vendor" and "endor" remain distinct.
def clean:
  if type == "string" then gsub("\\A\\s+|\\s+\\z"; "") else . end;
def advisory_id:
  clean | if type == "string" then ascii_upcase else . end;
def canonical:
  [((.id // "") | advisory_id),
   ((.pkg // "") | clean | ascii_downcase),
   ((.version // "") | clean | ascii_downcase | sub("\\Av(?=[0-9])"; ""))];

# Go binary catalogers report the standard library with distinct version
# prefixes. Use the toolchain spelling only for a typed Go stdlib package.
# Never strip "go" from arbitrary versions or coerce a vendor's suffix.
def normalize_stdlib($go):
  if $go and ((.pkg | clean | ascii_downcase) == "stdlib") then
    (.version | clean | ascii_downcase) as $v |
    if $v | test("\\A(?:go|v)?[0-9]+[.][0-9]+(?:[.][0-9]+)?(?:(?:beta|rc)[0-9]+)?\\z")
    then .version = ("go" + ($v | sub("^(?:go|v)"; "")))
    else . end
  else . end;
