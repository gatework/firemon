package operator

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon/internal/cli"
	"github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/store/artifact"
)

type invocation struct {
	environment, explicit, format string
	flags, operands               []string
	files                         *artifact.Workspace
}

func (s scope) invocation(ctx context.Context, t task, args map[string]any, fileFlags map[string]string) (*invocation, error) {
	environment, _ := args["environment"].(string)
	c := &invocation{explicit: s.environment}
	if !s.bound {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		layout := bootstrap.Env{Home: home, Environ: bootstrap.Environ(os.Environ()), App: "firemon"}
		name, source, _, err := layout.SuiteProfile(ctx, environment, "")
		if err != nil {
			return nil, err
		}
		if source != "default" {
			c.explicit = name
		}
		s.environment = name
		s.artifacts = filepath.Join(layout.EnvironmentDir(name), "artifacts")
	}
	c.environment = cmp.Or(s.environment, "default")
	delete(args, "environment")
	c.files = artifact.New(s.artifacts, "firemon", artifact.Options{MaxFiles: 4096})
	if err := c.prepare(ctx, t, args, fileFlags); err != nil {
		c.close()
		return nil, err
	}
	return c, nil
}

func (c *invocation) prepare(ctx context.Context, t task, args map[string]any, fileFlags map[string]string) error {
	if c.explicit != "" {
		c.flags = append(c.flags, "--environment="+c.explicit)
	}
	if raw, ok := args["management-ip"]; ok {
		ip, ok := raw.(string)
		addr, err := netip.ParseAddr(ip)
		if !ok || err != nil || addr.Zone() != "" || args["device-config"] == nil {
			return errors.New("management-ip requires an offline device configuration")
		}
		c.flags = append(c.flags, "--host="+addr.String())
		delete(args, "management-ip")
	}
	for field, flag := range fileFlags {
		raw, ok := args[field]
		if !ok {
			continue
		}
		ref, ok := raw.(string)
		if !ok {
			return errors.New("invalid artifact reference")
		}
		kind := artifact.FileOnly
		if field == "device-config" || field == "hits-dir" || field == "file" && t.path == "cache.import" && args["cloud-target"] == nil {
			kind = artifact.FileOrDirectory
		}
		local, err := c.files.Stage(ctx, ref, kind)
		if err == nil && t.path == "order.verify" && strings.HasSuffix(ref, ".order") {
			err = stageOrderPlans(ctx, c.files, ref, local)
		}
		if err != nil {
			return err
		}
		if flag == "" {
			c.operands = append(c.operands, local)
		} else {
			c.flags = append(c.flags, "--"+flag+"="+local)
		}
		delete(args, field)
	}
	if v, ok := args["report-format"]; ok {
		format, ok := v.(string)
		if !ok || !slices.Contains([]string{"json", "markdown", "text"}, format) {
			return errors.New("invalid report format")
		}
		c.format = format
		delete(args, "report-format")
	}
	if v, ok := args["verbose"]; ok {
		value := fmt.Sprint(v)
		switch value {
		case "0", "1", "2", "true", "false":
			c.flags = append(c.flags, "--verbose="+value)
		default:
			return errors.New("invalid verbosity")
		}
		delete(args, "verbose")
	}
	return c.exportOptions(t, args)
}

func (c *invocation) exportOptions(t task, args map[string]any) error {
	export, mode := false, ""
	if v, ok := args["export"]; ok {
		switch value := v.(type) {
		case bool:
			export = value
		case string:
			if t.path != "converge.plan" || value != "scripts" && value != "plans" {
				return errors.New("invalid export mode")
			}
			export, mode = true, value
		default:
			return errors.New("invalid export option")
		}
		delete(args, "export")
	}
	if export || t.action == "template" {
		dir, err := c.files.CreateOutputDir()
		if err != nil {
			return err
		}
		switch {
		case t.action == "template":
			c.flags = append(c.flags, "--template="+filepath.Join(dir, "mapping.yaml"))
		case t.path == "migrate":
			c.flags = append(c.flags, "--output="+dir)
		case t.path == "converge.plan":
			if mode != "plans" {
				c.flags = append(c.flags, "--output="+dir)
			}
			if mode != "scripts" {
				c.flags = append(c.flags, "--plan-out="+dir)
			}
		case t.path == "collect" && args["cloud-target"] != nil:
			c.flags = append(c.flags, "--snapshot-out="+filepath.Join(dir, "cloud.json"))
		case t.path == "collect":
			c.flags = append(c.flags, "--output="+dir)
		default:
			c.flags = append(c.flags, "--plan-out="+dir)
		}
	}
	return nil
}

func (c *invocation) close() { c.files.Close() }

func (c *invocation) run(ctx context.Context, args []string, out, errOut io.Writer) int {
	i := slices.Index(args, "--")
	if i < 0 {
		i = len(args)
	}
	args = slices.Insert(args, i, c.flags...)
	if len(c.operands) > 0 {
		args = append(args, "--")
		args = append(args, c.operands...)
	}
	if c.format == "" || c.format == "json" {
		return cli.RunOperatorEnvironment(ctx, c.environment, args, out, errOut)
	}
	args = slices.DeleteFunc(args, func(s string) bool { return s == "--json" })
	args = append(args, "--format="+c.format)
	var buf reportBuffer
	code := cli.RunOperatorEnvironment(ctx, c.environment, args, &buf, errOut)
	doc := map[string]any{"schema": "firemon.report.v2", "result": map[string]any{"format": c.format, "report": buf.String()}}
	if err := json.NewEncoder(out).Encode(doc); err != nil {
		return cli.ExitError
	}
	return code
}

type reportBuffer struct{ bytes.Buffer }

func (b *reportBuffer) Write(p []byte) (int, error) {
	if len(p) > 16<<20-b.Len() {
		return 0, errors.New("rendered report too large")
	}
	return b.Buffer.Write(p)
}

// Replace private staging paths in all results, including domain JSON values.
func (c *invocation) finish(ctx context.Context, doc map[string]any) (map[string]any, error) {
	if c.files.WorkDir() == "" {
		return doc, nil
	}
	ref := ""
	if c.files.HasOutput() && doc["status"] != "invalid" && doc["status"] != "failed" && doc["status"] != "incomplete" && doc["status"] != "interrupted" {
		name, files, err := c.files.PublishDirectory(ctx)
		if err != nil {
			return nil, err
		}
		doc["artifacts"] = files
		ref = name
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, err
	}
	// Staging paths are generated by the service. Escape them just as the
	// encoder escaped path components in the result.
	for _, p := range [][2]string{{filepath.Join(c.files.WorkDir(), "out"), ref}, {filepath.Join(c.files.WorkDir(), "in") + string(filepath.Separator), ""}} {
		a := strconv.Quote(p[0])
		b := strconv.Quote(p[1])
		body = bytes.ReplaceAll(body, []byte(a[1:len(a)-1]), []byte(b[1:len(b)-1]))
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var projected map[string]any
	if err := dec.Decode(&projected); err != nil {
		return nil, err
	}
	return projected, nil
}
