package config

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

const envPrefix = "VANTAGE_"

// shortNames are the variables whose names do not follow from their key in the file. They
// are older than the rule in envName and go on working. Where both are set, the name that
// follows the rule wins.
var shortNames = map[string]string{
	"VANTAGE_DEPENDENCY_SUPPRESSION":          "alerting.dependency_suppression",
	"VANTAGE_COLLECTOR_SCOPE":                 "alerting.collector_scope.enabled",
	"VANTAGE_COLLECTOR_SCOPE_MIN_UNEXPLAINED": "alerting.collector_scope.min_unexplained",
	"VANTAGE_COLLECTOR_SCOPE_MIN_DEVICES":     "alerting.collector_scope.min_devices",
	"VANTAGE_COLLECTOR_SCOPE_MIN_PERCENT":     "alerting.collector_scope.min_percent",
	"VANTAGE_BACKUP_HOST_KEY_POLICY":          "backup.ssh.host_key_policy",
	"VANTAGE_BACKUP_LEGACY_SSH":               "backup.ssh.legacy_algorithms",
	"VANTAGE_SYSLOG_READ_BUFFER":              "syslog.read_buffer_bytes",
	"VANTAGE_FLOW_READ_BUFFER":                "flow.read_buffer_bytes",
}

// envName is the variable that overrides a key of the file: poller.batch_size is
// VANTAGE_POLLER_BATCH_SIZE.
func envName(key string) string {
	return envPrefix + strings.ToUpper(strings.ReplaceAll(key, ".", "_"))
}

// setting is one key of the file and the place its value goes to.
type setting struct {
	key   string
	value reflect.Value
}

// settings lists every key there is. They are found by walking the structure and not
// written down here: a list written by hand is one that a new key is left out of, and then
// the variable somebody sets for it does nothing.
func settings(cfg *Config) []setting {
	var all []setting
	var walk func(prefix string, v reflect.Value)
	walk = func(prefix string, v reflect.Value) {
		for i := range v.NumField() {
			field := v.Type().Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("yaml"), ",")
			if !field.IsExported() || name == "-" {
				continue
			}
			if name == "" {
				name = strings.ToLower(field.Name) // what the YAML package does
			}
			if v.Field(i).Kind() == reflect.Struct {
				walk(prefix+name+".", v.Field(i))
				continue
			}
			all = append(all, setting{key: prefix + name, value: v.Field(i)})
		}
	}
	walk("", reflect.ValueOf(cfg).Elem())
	return all
}

// fromEnvironment applies the variables to cfg. It returns what whoever runs the server
// should be told: variables that look like settings and are none.
//
// A value that cannot be read is refused, as it is in the file. Passed over, it would leave
// VANTAGE_PUSH_FOUR_EYES=ture with nobody checking changes, and nothing would say so.
//
// Neither the warnings nor the error contain a value: it can be a password.
func fromEnvironment(cfg *Config, environ []string) (warnings []string, err error) {
	byKey := map[string]reflect.Value{}
	names := map[string]string{} // name of the variable to key
	for _, s := range settings(cfg) {
		byKey[s.key] = s.value
		names[envName(s.key)] = s.key
	}

	set := map[string]string{}
	for _, entry := range environ {
		// Windows has entries that begin with "=", and they are not ours.
		if name, value, ok := strings.Cut(entry, "="); ok && strings.HasPrefix(name, envPrefix) {
			set[name] = value
		}
	}

	// The short names first, so that the others win.
	var order, short []string
	for name := range set {
		if _, ok := shortNames[name]; ok {
			short = append(short, name)
		} else {
			order = append(order, name)
		}
	}
	slices.Sort(short)
	slices.Sort(order)

	for _, name := range append(short, order...) {
		key, known := names[name]
		if !known {
			key, known = shortNames[name], shortNames[name] != ""
		}
		if !known {
			if !notASetting.MatchString(name) && !fromKubernetes.MatchString(set[name]) {
				warnings = append(warnings, name+" is not a setting and does nothing; the name "+
					"follows from the key in the file, as VANTAGE_POLLER_BATCH_SIZE does from "+
					"poller.batch_size")
			}
			continue
		}
		if neverEmpty[key] && strings.TrimSpace(set[name]) == "" {
			continue
		}
		wants, ok := assign(byKey[key], set[name])
		switch {
		case !ok && wants == "":
			warnings = append(warnings, name+" does nothing: "+key+
				" can only be set in the configuration file")
		case !ok:
			return warnings, fmt.Errorf("%s cannot be read as a value for %s; it must be %s",
				name, key, wants)
		}
	}
	return warnings, nil
}

// notASetting are variables that begin like ours and are somebody else's: those of the
// tests, and those that Kubernetes puts into every container when there is a service called
// vantage. One of the latter ends in _PORT, as a mistyped setting may, and is told by its value.
var (
	notASetting    = regexp.MustCompile(`^VANTAGE_TEST_|_SERVICE_(HOST|PORT)(_|$)|_PORT_[0-9]+_(TCP|UDP|SCTP)(_|$)`)
	fromKubernetes = regexp.MustCompile(`^(tcp|udp|sctp)://`)
)

// neverEmpty are the texts that an empty variable leaves as they are, because empty is no
// value for them. For host_key_policy it would mean the default, and so take back a stricter
// one from the file. For the others, base_url among them, it is a way to switch something off.
var neverEmpty = map[string]bool{
	"backup.ssh.host_key_policy": true, "database_url": true, "listen": true, "key_file": true,
	"log_level": true, "log_format": true,
}

var durationType = reflect.TypeFor[time.Duration]()

// assign puts the text of a variable into a setting. If it cannot, it says what would have
// been right; or nothing, if no variable can hold such a setting.
//
// An empty variable leaves everything but texts and lists as it is, and see neverEmpty.
// Compose files pass on variables that are not set as empty ones.
func assign(dst reflect.Value, text string) (wants string, ok bool) {
	trimmed := strings.TrimSpace(text)
	switch {
	case dst.Kind() == reflect.String:
		dst.SetString(text)
		return "", true

	case dst.Type() == reflect.TypeFor[[]string]():
		dst.Set(reflect.ValueOf(splitList(text)))
		return "", true

	case dst.Type() == durationType:
		if trimmed == "" {
			return "", true
		}
		d, err := time.ParseDuration(trimmed)
		if err != nil {
			return "a duration such as 30s, 5m or 24h", false
		}
		dst.SetInt(int64(d))
		return "", true

	case dst.Kind() == reflect.Int:
		if trimmed == "" {
			return "", true
		}
		n, err := strconv.Atoi(trimmed)
		if err != nil {
			return "a whole number", false
		}
		dst.SetInt(int64(n))
		return "", true

	case dst.Kind() == reflect.Float64:
		if trimmed == "" {
			return "", true
		}
		f, err := strconv.ParseFloat(trimmed, 64)
		if err != nil {
			return "a number", false
		}
		dst.SetFloat(f)
		return "", true

	case dst.Kind() == reflect.Bool:
		if trimmed == "" {
			return "", true
		}
		b, ok := parseBool(trimmed)
		if !ok {
			return "true or false", false
		}
		dst.SetBool(b)
		return "", true
	}
	return "", false
}

// parseBool takes what the file takes, yes and no and on and off among it, and the 1 and 0
// that people write in an environment.
func parseBool(text string) (value, ok bool) {
	switch strings.ToLower(text) {
	case "true", "t", "yes", "y", "on", "1":
		return true, true
	case "false", "f", "no", "n", "off", "0":
		return false, true
	}
	return false, false
}

// splitList reads a comma-separated list, because a variable has no other way to hold one.
// Empty entries are dropped, so that a trailing comma does not become a zero-length
// community that matches a sender which sent none.
func splitList(text string) []string {
	var out []string
	for _, part := range strings.Split(text, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}
