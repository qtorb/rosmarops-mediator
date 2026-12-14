"""Fixed values of the mediator. Changing any of them is the owner's decision."""

DOMAIN = "rosmarops_witness"
BASE = "/api/rosmarops_witness"

# The only Home Assistant route the mediator forwards to (rule 7, default).
UPSTREAM_PATH = "/api/mcp/assist"

# Attempt limit, signed: 10 failed credentials from one address in 10 minutes
# block further failed attempts from that address until the window ends.
# A valid credential always passes.
MAX_FAILS = 10
WINDOW_SECONDS = 600

# OAuth sign-in.
CODE_TTL_SECONDS = 300          # authorization code
PENDING_TTL_SECONDS = 600       # an agent waiting for the person's approval
ACCESS_TTL_SECONDS = 3600       # access token
REFRESH_TTL_SECONDS = 30 * 86400  # refresh token, rotated on every use

# Local chain retention (rule 5).
RETENTION_DAYS = 180

# Values copied from MCP arguments into the chain (rule 4: entity, area).
# The action is the tool name itself. Nothing else from the arguments is kept.
NAMED_ARGS = ("name", "area", "floor")
MAX_NAMED_LEN = 128

# The witness (witness.v1 to app.rosmarops.com). Off until the app side is
# live (BA-135): signed 14-12, without the app on 2-01 the beta goes without
# the witness. Turning it on is a reviewed change, not a setting.
WITNESS_ENABLED = False

STORE_VERSION = 1
STORE_KEY = f"{DOMAIN}.state"
# Signed 14-12: Home Assistant's activity log must read that an agent acted.
SYSTEM_USER_NAME = "AI agent (via RosmarOps)"
