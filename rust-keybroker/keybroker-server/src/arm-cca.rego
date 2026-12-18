package arm_cca

default allow := false

allow if {
    input.eat_profile == "tag:ietf.org,2026:rats/ear#04"

    # platform part
    prec := input.submods.CCA_SSD_PLATFORM
    prec["ear_status"] == "affirming"

    # realm part
    rrec := input.submods.CCA_REALM
    rrec["ear_status"] == "warning"

    rtv := rrec["ear_trustworthiness_vector"]
    rtv["instance-identity"] == 2

    # check RIM value against known-good-values
    rclaims := rrec["ear_attester_claims"]
    rim := rclaims["cca-realm-initial-measurement"]
    rim in data["reference-values"]
}