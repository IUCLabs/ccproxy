package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/IUCLabs/ccproxy/adminapi"
)

const (
	envAdminEndpoint = "CCPROXY_ENDPOINT"
	envAdminToken    = "CCPROXY_TOKEN"
	maxAdminFile     = 64 << 10
	adminTimeout     = 30 * time.Second
)

type adminOpts struct {
	endpoint  string
	tokenFile string
	output    string
}

func newAdminCmd() *cobra.Command {
	o := &adminOpts{}
	cmd := &cobra.Command{
		Use:   "admin",
		Short: "Manage subscriptions, roles and keys through the admin API.",
		Long: "Manage subscriptions, roles and keys through the admin API.\n\n" +
			"The endpoint comes from --endpoint or " + envAdminEndpoint + ". The Vault identity token comes from " +
			envAdminToken + " or --token-file (- reads stdin).",
		Args: cobra.NoArgs,
	}
	pf := cmd.PersistentFlags()
	pf.StringVar(&o.endpoint, "endpoint", "", "admin API base URL (default $"+envAdminEndpoint+")")
	pf.StringVar(&o.tokenFile, "token-file", "", "file holding the identity token, - for stdin (default $"+envAdminToken+")")
	pf.StringVarP(&o.output, "output", "o", "table", "output format: table or json")
	cmd.AddCommand(newAdminSubscriptionCmd(o), newAdminRoleCmd(o), newAdminKeyCmd(o))
	return cmd
}

// client builds the API client. Errors never include the token.
func (o *adminOpts) client(cmd *cobra.Command) (*adminapi.Client, error) {
	if o.output != "table" && o.output != "json" {
		return nil, errors.New("--output must be table or json")
	}
	endpoint := o.endpoint
	if endpoint == "" {
		endpoint = os.Getenv(envAdminEndpoint)
	}
	if endpoint == "" {
		return nil, errors.New("no endpoint: set --endpoint or " + envAdminEndpoint)
	}
	token := os.Getenv(envAdminToken)
	if o.tokenFile != "" {
		raw, err := readLimited(cmd, o.tokenFile)
		if err != nil {
			return nil, fmt.Errorf("token file: %w", err)
		}
		token = string(raw)
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("no token: set " + envAdminToken + " or --token-file")
	}
	return &adminapi.Client{Endpoint: endpoint, Token: token, HTTPClient: &http.Client{Timeout: adminTimeout}}, nil
}

// readLimited reads path, or stdin for -, up to maxAdminFile bytes.
func readLimited(cmd *cobra.Command, path string) ([]byte, error) {
	var r io.Reader
	if path == "-" {
		r = cmd.InOrStdin()
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, maxAdminFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxAdminFile {
		return nil, fmt.Errorf("larger than %d bytes", maxAdminFile)
	}
	return raw, nil
}

// readRequest decodes one JSON object from path into v. Errors never quote
// the content, which may hold a subscription name.
func (o *adminOpts) readRequest(cmd *cobra.Command, path string, v any) error {
	if path == "-" && o.tokenFile == "-" {
		return errors.New("-f - and --token-file - cannot both read stdin")
	}
	raw, err := readLimited(cmd, path)
	if err != nil {
		return fmt.Errorf("-f: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return decodeError(err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("-f: file must hold one JSON object")
	}
	return nil
}

// decodeError names a field at most, mirroring the server's decode.
func decodeError(err error) error {
	if te, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && te.Field != "" {
		return fmt.Errorf("-f: field %q has the wrong type", te.Field)
	}
	if _, ok := errors.AsType[*time.ParseError](err); ok || strings.HasPrefix(err.Error(), "Time.UnmarshalJSON:") {
		return errors.New("-f: token_expires_at must be an RFC 3339 timestamp string")
	}
	if strings.HasPrefix(err.Error(), "json: unknown field ") {
		return errors.New("-f: unknown field")
	}
	return errors.New("-f: file must hold one JSON object")
}

// noneChanged errors if -f is combined with any of the named flags.
func noneChanged(cmd *cobra.Command, names ...string) error {
	for _, n := range names {
		if cmd.Flags().Changed(n) {
			return fmt.Errorf("-f cannot be combined with --%s", n)
		}
	}
	return nil
}

// wholeSeconds converts a positive whole-second duration flag.
func wholeSeconds(flag string, d time.Duration) (*int64, error) {
	if d <= 0 || d%time.Second != 0 {
		return nil, fmt.Errorf("--%s must be a positive whole number of seconds, such as 90s or 24h", flag)
	}
	s := int64(d / time.Second)
	return &s, nil
}

// rows writes table lines and keeps the first write error.
type rows struct {
	w   io.Writer
	err error
}

func (r *rows) line(format string, args ...any) {
	if r.err == nil {
		_, r.err = fmt.Fprintf(r.w, format+"\n", args...)
	}
}

func (o *adminOpts) emit(cmd *cobra.Command, v any, table func(r *rows)) error {
	out := cmd.OutOrStdout()
	if o.output == "json" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(v)
	}
	tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
	r := &rows{w: tw}
	table(r)
	if r.err != nil {
		return r.err
	}
	return tw.Flush()
}

func (o *adminOpts) done(cmd *cobra.Command, format string, args ...any) error {
	if o.output != "table" {
		return nil
	}
	_, err := fmt.Fprintf(cmd.OutOrStdout(), format+"\n", args...)
	return err
}

func fmtTime(t *time.Time) string {
	if t == nil {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func fmtList(s []string) string {
	if len(s) == 0 {
		return "-"
	}
	return strings.Join(s, ",")
}

func fmtSeconds(s int64) string {
	return (time.Duration(s) * time.Second).String()
}

func newAdminSubscriptionCmd(o *adminOpts) *cobra.Command {
	cmd := &cobra.Command{Use: "subscription", Aliases: []string{"subscriptions", "sub"}, Short: "Manage subscriptions.", Args: cobra.NoArgs}
	table := func(subs ...adminapi.Subscription) func(*rows) {
		return func(w *rows) {
			w.line("ALIAS\tNAME\tENABLED\tTOKEN EXPIRES\tUPDATED")
			for _, s := range subs {
				w.line("%s\t%s\t%t\t%s\t%s", s.Alias, s.Name, s.Enabled, fmtTime(s.TokenExpiresAt), fmtTime(&s.UpdatedAt))
			}
		}
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List subscriptions.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			subs, err := c.ListSubscriptions(cmd.Context())
			if err != nil {
				return err
			}
			return o.emit(cmd, adminapi.SubscriptionList{Subscriptions: subs}, table(subs...))
		},
	}
	get := &cobra.Command{
		Use:   "get <alias>",
		Short: "Show a subscription.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			s, err := c.GetSubscription(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return o.emit(cmd, s, table(s))
		},
	}
	var (
		name, expires, file string
		enabled             bool
	)
	put := &cobra.Command{
		Use:   "put <alias>",
		Short: "Create or replace a subscription.",
		Long:  "Create or replace a subscription. -f file.json keeps the name off argv and shell history.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var req adminapi.PutSubscriptionRequest
			if file != "" {
				if err := noneChanged(cmd, "name", "enabled", "token-expires-at"); err != nil {
					return err
				}
				if err := o.readRequest(cmd, file, &req); err != nil {
					return err
				}
			} else {
				if name == "" {
					return errors.New("--name or -f is required")
				}
				req.Name = name
				if cmd.Flags().Changed("enabled") {
					req.Enabled = &enabled
				}
				if expires != "" {
					t, err := time.Parse(time.RFC3339, expires)
					if err != nil {
						return errors.New("--token-expires-at must be an RFC 3339 timestamp, such as 2027-01-31T00:00:00Z")
					}
					req.TokenExpiresAt = &t
				}
			}
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			s, err := c.PutSubscription(cmd.Context(), args[0], req)
			if err != nil {
				return err
			}
			return o.emit(cmd, s, table(s))
		},
	}
	put.Flags().StringVar(&name, "name", "", "subscription name, the key of its OAuth token in Vault")
	put.Flags().BoolVar(&enabled, "enabled", true, "whether the subscription serves requests")
	put.Flags().StringVar(&expires, "token-expires-at", "", "when the OAuth token expires (RFC 3339)")
	put.Flags().StringVarP(&file, "file", "f", "", "read the request body from a JSON file, - for stdin")
	del := &cobra.Command{
		Use:   "delete <alias>",
		Short: "Delete a subscription.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			if err := c.DeleteSubscription(cmd.Context(), args[0]); err != nil {
				return err
			}
			return o.done(cmd, "deleted subscription %s", args[0])
		},
	}
	cmd.AddCommand(list, get, put, del)
	return cmd
}

func newAdminRoleCmd(o *adminOpts) *cobra.Command {
	cmd := &cobra.Command{Use: "role", Aliases: []string{"roles"}, Short: "Manage roles.", Args: cobra.NoArgs}
	table := func(roles ...adminapi.Role) func(*rows) {
		return func(w *rows) {
			w.line("NAME\tSUBSCRIPTIONS\tTTL\tMAX TTL\tMAX KEYS\tSERVICE ACCOUNTS\tGROUPS\tENTITIES")
			for _, r := range roles {
				w.line("%s\t%s\t%s\t%s\t%d\t%s\t%s\t%s", r.Name, fmtList(r.Subscriptions),
					fmtSeconds(r.TTLSeconds), fmtSeconds(r.MaxTTLSeconds), r.MaxKeysPerClient,
					fmtList(r.BoundServiceAccounts), fmtList(r.BoundGroups), fmtList(r.BoundEntities))
			}
		}
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List roles.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			roles, err := c.ListRoles(cmd.Context())
			if err != nil {
				return err
			}
			return o.emit(cmd, adminapi.RoleList{Roles: roles}, table(roles...))
		},
	}
	get := &cobra.Command{
		Use:   "get <name>",
		Short: "Show a role.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			r, err := c.GetRole(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return o.emit(cmd, r, table(r))
		},
	}
	var (
		subs, accounts, groups, entities []string
		ttl, maxTTL                      time.Duration
		maxKeys                          int
		file                             string
	)
	flagNames := []string{"subscriptions", "ttl", "max-ttl", "max-keys-per-client", "bound-service-accounts", "bound-groups", "bound-entities"}
	put := &cobra.Command{
		Use:   "put <name>",
		Short: "Create or replace a role.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			var req adminapi.PutRoleRequest
			if file != "" {
				if err := noneChanged(cmd, flagNames...); err != nil {
					return err
				}
				if err := o.readRequest(cmd, file, &req); err != nil {
					return err
				}
			} else {
				var err error
				if req.TTLSeconds, err = wholeSeconds("ttl", ttl); err != nil {
					return err
				}
				if req.MaxTTLSeconds, err = wholeSeconds("max-ttl", maxTTL); err != nil {
					return err
				}
				req.Subscriptions = subs
				req.MaxKeysPerClient = maxKeys
				req.BoundServiceAccounts = accounts
				req.BoundGroups = groups
				req.BoundEntities = entities
			}
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			r, err := c.PutRole(cmd.Context(), args[0], req)
			if err != nil {
				return err
			}
			return o.emit(cmd, r, table(r))
		},
	}
	f := put.Flags()
	f.StringSliceVar(&subs, "subscriptions", nil, "aliases of the subscriptions keys may use")
	f.DurationVar(&ttl, "ttl", 0, "default key lifetime, such as 24h (required without -f)")
	f.DurationVar(&maxTTL, "max-ttl", 0, "longest key lifetime a caller may ask for (required without -f)")
	f.IntVar(&maxKeys, "max-keys-per-client", 0, "active keys kept per subject; 0 means no cap")
	f.StringSliceVar(&accounts, "bound-service-accounts", nil, "service accounts (namespace/name) that may use the role")
	f.StringSliceVar(&groups, "bound-groups", nil, "Vault groups that may use the role")
	f.StringSliceVar(&entities, "bound-entities", nil, "Vault entity IDs that may use the role")
	f.StringVarP(&file, "file", "f", "", "read the request body from a JSON file, - for stdin")
	del := &cobra.Command{
		Use:   "delete <name>",
		Short: "Delete a role.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			if err := c.DeleteRole(cmd.Context(), args[0]); err != nil {
				return err
			}
			return o.done(cmd, "deleted role %s", args[0])
		},
	}
	cmd.AddCommand(list, get, put, del)
	return cmd
}

func keyStatus(k adminapi.Key, now time.Time) string {
	switch {
	case k.RevokedAt != nil && k.RevokedReason != "":
		return "revoked (" + k.RevokedReason + ")"
	case k.RevokedAt != nil:
		return "revoked"
	case !now.Before(k.ExpiresAt):
		return "expired"
	}
	return "active"
}

func newAdminKeyCmd(o *adminOpts) *cobra.Command {
	cmd := &cobra.Command{Use: "key", Aliases: []string{"keys"}, Short: "List and revoke issued keys.", Args: cobra.NoArgs}
	table := func(keys ...adminapi.Key) func(*rows) {
		now := time.Now()
		return func(w *rows) {
			w.line("ID\tROLE\tSUBJECT\tCLIENT\tISSUED\tEXPIRES\tSTATUS\tLAST USED")
			for _, k := range keys {
				client := k.ClientName
				if client == "" {
					client = "-"
				}
				w.line("%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s", k.ID, k.Role, k.Subject, client,
					fmtTime(&k.IssuedAt), fmtTime(&k.ExpiresAt), keyStatus(k, now), fmtTime(k.LastUsedAt))
			}
		}
	}
	var (
		role, subject string
		active        bool
		limit         int
	)
	list := &cobra.Command{
		Use:   "list",
		Short: "List keys, newest first.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f := adminapi.KeyFilter{Role: role, Subject: subject, Limit: limit}
			if cmd.Flags().Changed("active") {
				f.Active = &active
			}
			if cmd.Flags().Changed("limit") && limit < 1 {
				return errors.New("--limit must be at least 1")
			}
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			kl, err := c.ListKeys(cmd.Context(), f)
			if err != nil {
				return err
			}
			if err := o.emit(cmd, kl, table(kl.Keys...)); err != nil {
				return err
			}
			if kl.Truncated && o.output == "table" {
				_, err = fmt.Fprintln(cmd.ErrOrStderr(), "more keys matched than "+limitText(limit)+"; raise --limit or narrow the filter")
			}
			return err
		},
	}
	list.Flags().StringVar(&role, "role", "", "only keys of this role")
	list.Flags().StringVar(&subject, "subject", "", "only keys of this subject (Vault entity ID)")
	list.Flags().BoolVar(&active, "active", false, "only active keys (true) or only revoked and expired ones (false)")
	list.Flags().IntVar(&limit, "limit", 0, "most keys to list (default: the server's)")
	revoke := &cobra.Command{
		Use:   "revoke <id>",
		Short: "Revoke a key.",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			k, err := c.RevokeKey(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return o.emit(cmd, k, table(k))
		},
	}
	var allRole, allSubject string
	revokeAll := &cobra.Command{
		Use:   "revoke-all",
		Short: "Revoke every unrevoked key of a role, a subject, or both.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if allRole == "" && allSubject == "" {
				return errors.New("revoke-all needs --role or --subject")
			}
			c, err := o.client(cmd)
			if err != nil {
				return err
			}
			res, err := c.RevokeKeys(cmd.Context(), adminapi.RevokeKeysRequest{Role: allRole, Subject: allSubject})
			if err != nil {
				return err
			}
			return o.emit(cmd, res, func(w *rows) { w.line("revoked %d key(s)", res.Revoked) })
		},
	}
	revokeAll.Flags().StringVar(&allRole, "role", "", "revoke keys of this role")
	revokeAll.Flags().StringVar(&allSubject, "subject", "", "revoke keys of this subject (Vault entity ID)")
	cmd.AddCommand(list, revoke, revokeAll)
	return cmd
}

func limitText(limit int) string {
	if limit > 0 {
		return "--limit " + strconv.Itoa(limit)
	}
	return "the default limit"
}
