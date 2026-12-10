# Native port implementation contract

All files use `package main`. Only Go standard library; build with CGO_ENABLED=0. No embedded Python or Python subprocesses. Primary target linux/mipsle GOMIPS=softfloat (R3G), plus linux/arm64 for live device acceptance. Existing Python source stays untouched.

Shared types owned by root in core.go:

- `type M = map[string]any`
- `Config { Version string; PhysicalInterface string; Profiles []Profile; Time M; Routing M; IPv6 M; DNS M }` with same snake_case JSON fields as Python.
- `Profile { ID, Label, Alias, Username, Password, MAC string; Unit, Weight int; Enabled, IPv6Enabled bool }`.
- `Session { ID, Label, Interface, IPv4, Peer, IPv6, State string; PID, Weight int; Enabled, Up, Authenticated bool }` JSON matches Python state. Password/username never in Session.
- `LoadConfig(path string) (*Config,error)`, `SaveConfig(path string,c *Config) error`, `ValidateConfig(c *Config) error`, `DefaultConfig() *Config`, `DisplayAccount(p Profile,index int) string`.
- map helpers `text(m M,key, fallback string) string`, `number(m M,key string,fallback float64) float64`, `boolean(m M,key string,fallback bool) bool`, `stringList(v any) []string`, `object(v any) M`, `objectList(v any) []M`.
- `Run(args ...string) (string,error)`, `RunInput(input string,args ...string) (string,error)` bounded commands, no shell interpolation; errors do not contain command args/output (credentials).
- `ReadJSON(path string,out any) error`, `WriteJSON(path string,value any) error`, `Mono() float64` (Linux boot uptime), `Exists(path string) bool`.

Backend contracts owned by routing agent in network.go / ipv6.go / dns.go:

- `type NetworkManager struct`, `NewNetworkManager(c *Config,runtime string) *NetworkManager`.
- `Apply(sessions []Session,full bool) (M,error)` source-only when false, full LAN when true, four policies, fw3/fw4 selection, `extra_excluded_cidrs`, `passthrough_marks`, and optional `dns.hijack_lan_dns`; `FirewallIntact() bool` kernel-truth self-heal probe; `ReconcileFirewallSignal(runtime string) M`; `Cleanup() error`.
- `type IPv6Manager`, `NewIPv6Manager(c *Config,runtime string) *IPv6Manager`, `Apply(sessions []Session) (M,error)`, `Cleanup() error`. It owns odhcp6c lifecycle, PD callback `PDCallback(args []string) error` before config/manager lock.
- `ApplyDNS(c *Config,runtime string) (M,error)`, `CleanupDNS(c *Config,runtime string) error`.
- `ApplyOpenClash(c *Config,runtime string) (M,error)`, `CleanupOpenClash(c *Config,runtime string) error`, `InspectOpenClash(c *Config) M`: opt-in `.list` hooks + fail-closed `openclash_custom_overwrite.sh` in-place `Value` Ruby sync (`sh -n`, `0755`, CAS rollback) and read-only multi-plugin DNS pollution diagnostics.
- `MigrateSrun71(sourcePath,targetPath string,dryRun,openclashPreset,force bool) (M,error)`: non-destructive `/etc/srun71/config.json` -> `/etc/srunfusion/config.json` migration preserving cold backup and hiding credentials.

PPP lifecycle contracts owned by PPP agent in ppp.go / manager.go:

- `NewPPPSession(p Profile,phy,runtime,encoding string) *PPPSession`; `.Start() error`, `.Poll() Session`, `.Stop() error`.
- `NewManager(c *Config,runtime string) *Manager`, `.Daemon() error`, `.Start() (M,error)`, `.Stop() error`, `.Status() M`.
- root supplies `Synchronize(c *Config,runtime,bindAddress,iface string,apply bool) (M,error)`; manager must only use real synchronization result and SRUN3 temporary bootstrap on no path, preserve global clock unless apply=true real request.
- `EncodeUsername(username,mode string,now time.Time) ([]byte,error)` root provides in core.go.

Terminal contract owned by UI agent in terminal.go / configure.go:

- `Menu(configPath string) error`, `Configure(configPath string) error`, `Monitor(configPath string) error`, `TimeMenu(configPath string) error`.
- root supplies `ServiceAction(action,configPath string,start bool) (M,error)`, `ServiceStatus(configPath string) M`, `PublicSnapshot(configPath string) (M,error)`, `SynchronizeNow(configPath string) (M,error)`.
- Default no args menu. Same 1..9/0 main operations, menu6 idempotent. Config menu same 1..9/0 and username/alias display as Python; save does not reconnect. ANSI diff rendering, UTF-8 and cursor restoration. Never print passwords. Restore preferences retains profiles + LAN.

Each agent owns their files; root owns core.go, time.go, service.go, main.go, build/release scripts and integration. Do not invoke installed production service stop/start during implementation. Network host fakes or pure rule plan tests plus isolated live verification precede any cutover. Dedicated native config/runtime/service roots prevent conflicts until accepted.
