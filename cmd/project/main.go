// Command project runs repository lifecycle tasks and check-only quality gates.
package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"debug/buildinfo"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	goVersion          = "go1.24.3"
	goplsVersion       = "v0.20.0"
	golangciVersion    = "2.1.6"
	gitleaksSourceURL  = "https://raw.githubusercontent.com/gitleaks/gitleaks/master/config/gitleaks.toml"
	semverNumber       = `(0|[1-9][0-9]*)`
	semverIdentifier   = `(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)`
	pluginArtifactName = "cpa-masking"
)

var (
	stages        = []string{"tools", "version", "format", "modules", "vet", "lsp", "lint", "build", "test"}
	semverPattern = regexp.MustCompile(`^` + semverNumber + `\.` + semverNumber + `\.` + semverNumber + `(-` + semverIdentifier + `(\.` + semverIdentifier + `)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	commitPattern = regexp.MustCompile(`^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)(\([a-z0-9][a-z0-9_./-]*\))?!?: [^\s].*$`)
	mergePattern  = regexp.MustCompile(`^Merge (branch |remote-tracking branch |pull request |tag ).+$`)
	revertPattern = regexp.MustCompile(`^Revert ".+"$`)
)

type options struct {
	command     string
	stages      repeatedFlag
	tag         string
	messageFile string
	commitRange string
	githubEvent bool
	verbose     bool
}

type repeatedFlag []string

func (value *repeatedFlag) String() string { return strings.Join(*value, ",") }

func (value *repeatedFlag) Set(item string) error {
	*value = append(*value, item)
	return nil
}

type controller struct {
	root    string
	out     string
	tools   string
	env     []string
	verbose bool
}

type runPolicy struct {
	nonemptyFails bool
	stderrFails   bool
}

func main() {
	if err := dispatch(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func parseOptions(args []string) (options, error) {
	var result options
	if len(args) == 0 {
		return result, errors.New("usage: go run ./cmd/project <quality|build|test|package|bootstrap|commit-msg|version|update-rules> [options]")
	}
	result.command = args[0]
	allowed := map[string]string{
		"quality":      "stage tag message-file commit-range github-event verbose",
		"build":        "verbose",
		"test":         "verbose",
		"package":      "verbose",
		"bootstrap":    "verbose",
		"update-rules": "verbose",
		"commit-msg":   "message-file commit-range github-event verbose",
		"version":      "tag verbose",
	}
	permitted, ok := allowed[result.command]
	if !ok {
		return result, fmt.Errorf("unknown command %q", result.command)
	}
	flags := flag.NewFlagSet(result.command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	flags.Var(&result.stages, "stage", "quality stage (repeatable)")
	flags.StringVar(&result.tag, "tag", "", "release tag matching VERSION")
	flags.StringVar(&result.messageFile, "message-file", "", "commit message file")
	flags.StringVar(&result.commitRange, "commit-range", "", "Git revision range")
	flags.BoolVar(&result.githubEvent, "github-event", false, "validate GitHub event commits")
	flags.BoolVar(&result.verbose, "verbose", false, "show successful tool output")
	if err := flags.Parse(args[1:]); err != nil {
		return result, err
	}
	if flags.NArg() != 0 {
		return result, fmt.Errorf("unexpected arguments: %s", strings.Join(flags.Args(), " "))
	}
	var invalid error
	flags.Visit(func(item *flag.Flag) {
		if !strings.Contains(" "+permitted+" ", " "+item.Name+" ") {
			invalid = errors.Join(invalid, fmt.Errorf("--%s is not supported by %s", item.Name, result.command))
		}
	})
	if invalid != nil {
		return result, invalid
	}
	for _, selected := range result.stages {
		if !slices.Contains(stages, selected) {
			return result, fmt.Errorf("unknown quality stage %q", selected)
		}
	}
	if result.command == "commit-msg" && result.messageFile == "" && result.commitRange == "" && !result.githubEvent {
		return result, errors.New("commit-msg requires --message-file, --commit-range or --github-event")
	}
	return result, nil
}

func dispatch(args []string) error {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		printHelp()
		return nil
	}
	settings, err := parseOptions(args)
	if errors.Is(err, flag.ErrHelp) {
		printHelp()
		return nil
	}
	if err != nil {
		return err
	}
	root, err := repositoryRoot(settings.command)
	if err != nil {
		return err
	}
	c, err := newController(root, settings.verbose)
	if err != nil {
		return err
	}
	switch settings.command {
	case "quality":
		err = c.quality(settings.stages, settings.tag)
		if err == nil {
			err = c.commitMessages(settings.messageFile, settings.commitRange)
		}
		if err == nil && settings.githubEvent {
			err = c.githubEventMessages()
		}
		if err == nil && settings.messageFile == "" && settings.commitRange == "" && !settings.githubEvent {
			err = c.pendingMessages()
		}
		if err == nil {
			fmt.Println("quality passed")
		}
	case "version":
		v, vErr := c.version(settings.tag)
		if vErr == nil {
			fmt.Println(v)
		}
		err = vErr
	case "build":
		err = c.build()
	case "test":
		err = c.test(false)
	case "package":
		err = c.bundle()
	case "bootstrap":
		err = c.bootstrap()
	case "update-rules":
		err = c.updateRules()
	case "commit-msg":
		err = c.commitMessages(settings.messageFile, settings.commitRange)
		if err == nil && settings.githubEvent {
			err = c.githubEventMessages()
		}
	}
	return err
}

func printHelp() {
	fmt.Println("Usage: go run ./cmd/project <command> [options]")
	fmt.Println("Commands: quality, build, test, package, bootstrap, update-rules, commit-msg, version")
	fmt.Println("Quality stages:", strings.Join(stages, ", "))
	fmt.Println("Options: --stage NAME (repeatable), --tag TAG, --message-file PATH, --commit-range RANGE, --github-event, --verbose")
}

func repositoryRoot(command string) (string, error) {
	current, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for candidate := current; ; candidate = filepath.Dir(candidate) {
		if regularFile(filepath.Join(candidate, "go.mod")) && (regularFile(filepath.Join(candidate, "VERSION")) || command == "commit-msg") {
			return candidate, nil
		}
		if filepath.Dir(candidate) == candidate {
			break
		}
	}
	if command == "commit-msg" {
		probe := exec.Command("git", "rev-parse", "--show-toplevel")
		probe.Dir = current
		output, probeErr := probe.Output()
		if probeErr == nil {
			candidate := strings.TrimSpace(string(output))
			if info, statErr := os.Stat(candidate); statErr == nil && info.IsDir() {
				return filepath.Abs(candidate)
			}
		}
	}
	return "", errors.New("cannot locate repository root from current directory (go.mod and VERSION required)")
}

func regularFile(name string) bool {
	info, err := os.Lstat(name)
	return err == nil && info.Mode().IsRegular()
}

func newController(root string, verbose bool) (*controller, error) {
	out := filepath.Join(root, "out")
	tools := os.Getenv("MASKING_TOOLS_ROOT")
	if tools == "" {
		tools = filepath.Join(out, "tools")
	}
	tools, err := filepath.Abs(tools)
	if err != nil {
		return nil, err
	}
	c := &controller{root: root, out: out, tools: tools, verbose: verbose}
	env := make(map[string]string)
	for _, entry := range os.Environ() {
		key, value, found := strings.Cut(entry, "=")
		if found {
			env[key] = value
		}
	}
	locations := map[string]string{
		"GOCACHE": "cache/go-build", "GOMODCACHE": "cache/go-mod", "GOPATH": "cache/gopath",
		"GOBIN": "tools/bin", "GOTMPDIR": "tmp/go", "GOLANGCI_LINT_CACHE": "cache/golangci-lint",
		"GOPLSCACHE": "cache", "XDG_CACHE_HOME": "cache/xdg", "XDG_CONFIG_HOME": "config",
		"XDG_DATA_HOME": "data", "TMPDIR": "tmp", "TMP": "tmp", "TEMP": "tmp",
		"GOENV": "config/go.env", "GOTELEMETRYDIR": "telemetry",
	}
	for key, relative := range locations {
		location := filepath.Join(out, filepath.FromSlash(relative))
		directory := location
		if key == "GOENV" {
			directory = filepath.Dir(location)
		}
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return nil, err
		}
		env[key] = location
	}
	if err := os.MkdirAll(filepath.Join(out, "logs"), 0o755); err != nil {
		return nil, err
	}
	artifactModule := filepath.Join(out, "go.mod")
	if _, err := os.Stat(artifactModule); errors.Is(err, fs.ErrNotExist) {
		if err := os.WriteFile(artifactModule, []byte("module cpa-masking/artifacts\n"), 0o644); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	maps.Copy(env, map[string]string{
		"CGO_ENABLED": "1", "GOFLAGS": "-mod=readonly -modcacherw", "GOTOOLCHAIN": "local",
		"GOWORK": "off", "GOTELEMETRY": "off", "MASKING_TOOLS_ROOT": tools,
	})
	for _, key := range []string{"GOOS", "GOARCH", "GODEBUG", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS"} {
		delete(env, key)
	}
	for key, value := range env {
		c.env = append(c.env, key+"="+value)
	}
	sort.Strings(c.env)
	return c, nil
}

func (c *controller) execute(args []string, policy runPolicy) ([]byte, error) {
	stdout, stderr, err := c.capture(args)
	stdoutNonempty := len(bytes.TrimSpace(stdout)) != 0
	stderrNonempty := len(bytes.TrimSpace(stderr)) != 0
	failed := err != nil || (policy.nonemptyFails && (stdoutNonempty || stderrNonempty)) || (policy.stderrFails && stderrNonempty)
	if failed || c.verbose {
		showCommand(args, stdout, stderr)
	}
	if failed {
		if err != nil {
			return nil, fmt.Errorf("command failed: %s: %w", args[0], err)
		}
		return nil, fmt.Errorf("command emitted blocking diagnostics: %s", args[0])
	}
	return stdout, nil
}

func (c *controller) capture(args []string) ([]byte, []byte, error) {
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Dir = c.root
	cmd.Env = c.env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	return stdout.Bytes(), stderr.Bytes(), err
}

func showCommand(args []string, stdout, stderr []byte) {
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = fmt.Sprintf("%q", arg)
	}
	fmt.Fprintln(os.Stderr, "$", strings.Join(quoted, " "))
	for _, output := range [][]byte{stdout, stderr} {
		if len(output) != 0 {
			fmt.Fprint(os.Stderr, string(output))
			if output[len(output)-1] != '\n' {
				fmt.Fprintln(os.Stderr)
			}
		}
	}
}

func (c *controller) executable(name string) (string, error) {
	local := filepath.Join(c.tools, "bin", name+executableSuffix())
	if regularFile(local) {
		return local, nil
	}
	found, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("missing %s; run go run ./cmd/project bootstrap: %w", name, err)
	}
	return filepath.Abs(found)
}

func executableSuffix() string {
	if runtime.GOOS == "windows" {
		return ".exe"
	}
	return ""
}

func (c *controller) tool(name string, policy runPolicy, args ...string) ([]byte, error) {
	binary, err := c.executable(name)
	if err != nil {
		return nil, err
	}
	return c.execute(append([]string{binary}, args...), policy)
}

func (c *controller) ownedFiles(suffix string) ([]string, error) {
	excluded := []string{"out", ".git", "_ref", "vendor", "node_modules"}
	var files []string
	err := filepath.WalkDir(c.root, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name != c.root && slices.Contains(excluded, entry.Name()) {
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fmt.Errorf("owned source cannot be a symlink: %s", name)
		}
		if !entry.IsDir() && strings.HasSuffix(entry.Name(), suffix) {
			files = append(files, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no owned %s files discovered", suffix)
	}
	return files, nil
}

func (c *controller) checkTools() error {
	banner, err := c.tool("go", runPolicy{}, "version")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(banner), "go version "+goVersion+" ") {
		return fmt.Errorf("go toolchain %s required; found %s", goVersion, strings.TrimSpace(string(banner)))
	}
	banner, err = c.tool("gopls", runPolicy{}, "version")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Fields(string(banner)), goplsVersion) {
		return fmt.Errorf("gopls %s required; found %s", goplsVersion, strings.TrimSpace(string(banner)))
	}
	banner, err = c.tool("golangci-lint", runPolicy{}, "version")
	if err != nil {
		return err
	}
	if !matchesGolangciVersion(string(banner)) {
		return fmt.Errorf("golangci-lint %s, built with %s, required; found %s", golangciVersion, goVersion, strings.TrimSpace(string(banner)))
	}
	binary, err := c.executable("gopls")
	if err != nil {
		return err
	}
	args := []string{binary, "help", "check"}
	stdout, stderr, err := c.capture(args)
	if err != nil || c.verbose {
		showCommand(args, stdout, stderr)
	}
	if err != nil {
		return fmt.Errorf("gopls help check failed: %w", err)
	}
	if !bytes.Contains(stdout, []byte("-severity=string")) && !bytes.Contains(stderr, []byte("-severity=string")) {
		return errors.New("gopls check severity option is unavailable")
	}
	return nil
}

func (c *controller) version(tag string) (string, error) {
	data, err := os.ReadFile(filepath.Join(c.root, "VERSION"))
	if err != nil {
		return "", err
	}
	value := strings.TrimSpace(string(data))
	if !semverPattern.MatchString(value) {
		return "", errors.New("VERSION must contain a SemVer product version")
	}
	source, err := os.ReadFile(filepath.Join(c.root, "version.go"))
	if err != nil {
		return "", err
	}
	if !bytes.Contains(source, []byte("//go:embed VERSION")) {
		return "", errors.New("product version must embed root VERSION")
	}
	tagSupplied := tag != ""
	if !tagSupplied {
		tag, tagSupplied = os.LookupEnv("RELEASE_TAG")
	}
	if tagSupplied && tag != "v"+value {
		return "", fmt.Errorf("release tag %q must equal v%s", tag, value)
	}
	return value, nil
}

func (c *controller) formatCheck() error {
	files, err := c.ownedFiles(".go")
	if err != nil {
		return err
	}
	_, err = c.tool("gofmt", runPolicy{nonemptyFails: true}, append([]string{"-l"}, files...)...)
	return err
}

func (c *controller) modules() (resultErr error) {
	files, err := c.ownedFiles("go.mod")
	if err != nil {
		return err
	}
	for _, name := range files {
		if name != filepath.Join(c.root, "go.mod") {
			return fmt.Errorf("undeclared nested Go module: %s", name)
		}
	}
	stage, err := os.MkdirTemp(filepath.Join(c.out, "tmp"), "module-download-")
	if err != nil {
		return err
	}
	defer func() {
		resultErr = errors.Join(resultErr, os.RemoveAll(stage))
	}()
	for _, name := range []string{"go.mod", "go.sum"} {
		data, err := os.ReadFile(filepath.Join(c.root, name))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(stage, name), data, 0o600); err != nil {
			return err
		}
	}
	if _, err := c.tool("go", runPolicy{stderrFails: true}, "mod", "download", "-modfile="+filepath.Join(stage, "go.mod"), "all"); err != nil {
		return err
	}
	if _, err := c.tool("go", runPolicy{nonemptyFails: true}, "mod", "tidy", "-diff"); err != nil {
		return err
	}
	_, err = c.tool("go", runPolicy{}, "mod", "verify")
	return err
}

func (c *controller) vet() error {
	_, err := c.tool("go", runPolicy{nonemptyFails: true}, "vet", "./...")
	return err
}

func (c *controller) lsp() error {
	files, err := c.ownedFiles(".go")
	if err != nil {
		return err
	}
	byDir := make(map[string][]string)
	for _, name := range files {
		dir := filepath.Dir(name)
		byDir[dir] = append(byDir[dir], name)
	}
	dirs := make([]string, 0, len(byDir))
	for dir := range byDir {
		dirs = append(dirs, dir)
	}
	sort.Strings(dirs)
	for _, dir := range dirs {
		args := []string{"-logfile=" + filepath.Join(c.out, "logs", "gopls.log"), "check", "-severity=hint"}
		if _, err := c.tool("gopls", runPolicy{nonemptyFails: true}, append(args, byDir[dir]...)...); err != nil {
			return err
		}
	}
	return nil
}

func (c *controller) lint() error {
	if _, err := c.tool("golangci-lint", runPolicy{}, "config", "verify"); err != nil {
		return err
	}
	_, err := c.tool("golangci-lint", runPolicy{nonemptyFails: true}, "run", "--show-stats=false", "--max-issues-per-linter=0", "--max-same-issues=0", "--uniq-by-line=false", "./...")
	return err
}

func targetPlatform() (string, string) {
	goos := os.Getenv("TARGET_GOOS")
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := os.Getenv("TARGET_GOARCH")
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	return goos, goarch
}

func (c *controller) libraryPath() (string, error) {
	goos, goarch := targetPlatform()
	var extension string
	switch goos + "/" + goarch {
	case "windows/amd64", "windows/arm64":
		extension = ".dll"
	case "linux/amd64", "linux/arm64", "freebsd/amd64":
		extension = ".so"
	case "darwin/amd64", "darwin/arm64":
		extension = ".dylib"
	default:
		return "", fmt.Errorf("unsupported target: %s/%s", goos, goarch)
	}
	return filepath.Join(c.out, "bin", pluginArtifactName+extension), nil
}

func headerPath(artifact string) string {
	return strings.TrimSuffix(artifact, filepath.Ext(artifact)) + ".h"
}

func (c *controller) build() error {
	if _, err := c.version(""); err != nil {
		return err
	}
	artifact, err := c.libraryPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(artifact), 0o755); err != nil {
		return err
	}
	for _, name := range []string{artifact, headerPath(artifact)} {
		if err := os.Remove(name); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	if _, err := c.tool("go", runPolicy{stderrFails: true}, "mod", "download"); err != nil {
		return err
	}
	goos, goarch := targetPlatform()
	buildCtrl := *c
	buildEnv := append([]string(nil), c.env...)
	buildEnv = append(buildEnv, "GOOS="+goos, "GOARCH="+goarch)
	if cc := os.Getenv("TARGET_CC"); cc != "" {
		buildEnv = append(buildEnv, "CC="+cc)
	}
	if cxx := os.Getenv("TARGET_CXX"); cxx != "" {
		buildEnv = append(buildEnv, "CXX="+cxx)
	}
	buildCtrl.env = buildEnv
	if _, err := buildCtrl.tool("go", runPolicy{nonemptyFails: true}, "build", "-trimpath", "-buildmode=c-shared", "-o", artifact, "./cmd/cpa-masking"); err != nil {
		return err
	}
	info, err := os.Stat(artifact)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("missing c-shared artifact: %s", artifact)
	}
	header, err := os.ReadFile(headerPath(artifact))
	if err != nil {
		return err
	}
	if !bytes.Contains(header, []byte("cliproxy_plugin_init")) {
		return errors.New("generated C header must declare cliproxy_plugin_init")
	}
	return nil
}

func (c *controller) test(prebuilt bool) error {
	if !prebuilt {
		if err := c.modules(); err != nil {
			return err
		}
		if err := c.build(); err != nil {
			return err
		}
	}
	artifact, err := c.libraryPath()
	if err != nil {
		return err
	}
	if !regularFile(artifact) {
		return fmt.Errorf("native smoke requires prebuilt library: %s", artifact)
	}
	child := *c
	child.env = make([]string, 0, len(c.env)+1)
	for _, entry := range c.env {
		if !strings.HasPrefix(entry, "MASKING_TEST_LIBRARY=") {
			child.env = append(child.env, entry)
		}
	}
	child.env = append(child.env, "MASKING_TEST_LIBRARY="+artifact)
	args := []string{"test", "-json", "-count=1", "-timeout=15m"}
	if runtime.GOOS != "windows" {
		args = append(args, "-race")
	}
	args = append(args, "./...")
	output, err := child.tool("go", runPolicy{stderrFails: true}, args...)
	if err != nil {
		return err
	}
	var passed, native bool
	for line := range bytes.SplitSeq(output, []byte{'\n'}) {
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var event struct {
			Action  string
			Package string
			Test    string
		}
		if err := json.Unmarshal(line, &event); err != nil {
			fmt.Fprint(os.Stderr, string(output))
			return fmt.Errorf("invalid Go test JSON: %w", err)
		}
		if event.Action == "pass" && event.Test != "" {
			passed = true
			if event.Package == "cpa-masking" && event.Test == "TestNativeABI" {
				native = true
			}
		}
	}
	if !passed {
		fmt.Fprint(os.Stderr, string(output))
		return errors.New("go tests discovered no passing tests")
	}
	if !native {
		fmt.Fprint(os.Stderr, string(output))
		return errors.New("native smoke test did not execute")
	}
	return nil
}

func (c *controller) bundle() (resultErr error) {
	if err := c.build(); err != nil {
		return err
	}
	value, err := c.version("")
	if err != nil {
		return err
	}
	artifact, err := c.libraryPath()
	if err != nil {
		return err
	}
	info, err := buildinfo.ReadFile(artifact)
	if err != nil {
		return err
	}
	dependencyLicenses, err := c.dependencyNotices(info)
	if err != nil {
		return err
	}
	buildInfo := fmt.Appendf(nil, "product\t%s\nversion\t%s\n%s", pluginArtifactName, value, info.String())
	goRoot, err := c.tool("go", runPolicy{stderrFails: true}, "env", "GOROOT")
	if err != nil {
		return err
	}
	toolchainRoot := strings.TrimSpace(string(goRoot))
	if !filepath.IsAbs(toolchainRoot) {
		return errors.New("toolchain must provide an absolute GOROOT for license notices")
	}
	directory := filepath.Join(c.out, "dist")
	if err := os.MkdirAll(directory, 0o755); err != nil {
		return err
	}
	goos, goarch := targetPlatform()
	archive := filepath.Join(directory, fmt.Sprintf("%s_%s_%s_%s.zip", pluginArtifactName, value, goos, goarch))
	file, err := os.Create(archive)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	archiveHash := sha256.New()
	writer := zip.NewWriter(io.MultiWriter(file, archiveHash))
	files := [][2]string{
		{artifact, filepath.Base(artifact)},
		{headerPath(artifact), filepath.Base(headerPath(artifact))},
		{filepath.Join(c.root, "cmd", "cpa-masking", "native.h"), "native.h"},
		{filepath.Join(toolchainRoot, "LICENSE"), "licenses/Go-LICENSE"},
		{filepath.Join(toolchainRoot, "PATENTS"), "licenses/Go-PATENTS"},
	}
	for _, relative := range []string{
		"VERSION", "LICENSE", "README.md", "README.en.md",
		"docs/development.md", ".github/release-notes/v" + value + ".md",
	} {
		files = append(files, [2]string{filepath.Join(c.root, filepath.FromSlash(relative)), relative})
	}
	var checksums []byte
	for _, member := range files {
		digest, err := addZipFile(writer, member[0], member[1])
		if err != nil {
			return errors.Join(err, writer.Close())
		}
		checksums = fmt.Appendf(checksums, "%x  %s\n", digest, member[1])
	}
	for _, item := range []struct {
		name string
		data []byte
	}{
		{"licenses/THIRD-PARTY.txt", dependencyLicenses},
		{"build-info.txt", buildInfo},
	} {
		member, err := writer.Create(item.name)
		if err != nil {
			return errors.Join(err, writer.Close())
		}
		if _, err := member.Write(item.data); err != nil {
			return errors.Join(err, writer.Close())
		}
		checksums = fmt.Appendf(checksums, "%x  %s\n", sha256.Sum256(item.data), item.name)
	}
	manifest, err := writer.Create("checksums.sha256")
	if err != nil {
		return errors.Join(err, writer.Close())
	}
	if _, err := manifest.Write(checksums); err != nil {
		return errors.Join(err, writer.Close())
	}
	if err := writer.Close(); err != nil {
		return err
	}
	if err := file.Sync(); err != nil {
		return err
	}
	return os.WriteFile(archive+".sha256", fmt.Appendf(nil, "%x  %s\n", archiveHash.Sum(nil), filepath.Base(archive)), 0o644)
}

func (c *controller) dependencyNotices(info *buildinfo.BuildInfo) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("Third-party Go module licenses\n\n")
	if _, err := c.tool("go", runPolicy{stderrFails: true}, "mod", "download"); err != nil {
		return nil, err
	}
	outBytes, err := c.tool("go", runPolicy{stderrFails: true}, "list", "-m", "-json", "all")
	if err != nil {
		return nil, err
	}
	type modInfo struct {
		Path    string
		Version string
		Dir     string
		Main    bool
	}
	dirs := make(map[string]modInfo)
	dec := json.NewDecoder(bytes.NewReader(outBytes))
	for {
		var m modInfo
		if decErr := dec.Decode(&m); errors.Is(decErr, io.EOF) {
			break
		} else if decErr != nil {
			return nil, decErr
		}
		if !m.Main {
			dirs[m.Path] = m
		}
	}
	for _, dep := range info.Deps {
		fmt.Fprintf(&buf, "========================================================================\n")
		fmt.Fprintf(&buf, "Module: %s@%s (sum: %s)\n", dep.Path, dep.Version, dep.Sum)
		if m, ok := dirs[dep.Path]; ok && m.Dir != "" {
			for _, candidate := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "NOTICE"} {
				p := filepath.Join(m.Dir, candidate)
				if raw, rErr := os.ReadFile(p); rErr == nil {
					fmt.Fprintf(&buf, "--- %s ---\n", candidate)
					buf.Write(raw)
					if len(raw) > 0 && raw[len(raw)-1] != '\n' {
						buf.WriteByte('\n')
					}
					break
				}
			}
		}
	}
	return buf.Bytes(), nil
}

func addZipFile(writer *zip.Writer, name, destination string) (digest [sha256.Size]byte, resultErr error) {
	if !regularFile(name) {
		return digest, fmt.Errorf("missing or unsafe package member: %s", name)
	}
	file, err := os.Open(name)
	if err != nil {
		return digest, err
	}
	defer func() { resultErr = errors.Join(resultErr, file.Close()) }()
	info, err := file.Stat()
	if err != nil {
		return digest, err
	}
	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return digest, err
	}
	header.Name = destination
	header.Method = zip.Deflate
	member, err := writer.CreateHeader(header)
	if err != nil {
		return digest, err
	}
	memberHash := sha256.New()
	if _, err := io.Copy(io.MultiWriter(member, memberHash), file); err != nil {
		return digest, err
	}
	memberHash.Sum(digest[:0])
	return digest, nil
}

func validateMessage(message []byte) error {
	if !utf8.Valid(message) {
		return errors.New("commit message must be valid UTF-8")
	}
	text := strings.TrimPrefix(string(message), "\ufeff")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	lines := strings.Split(text, "\n")
	if text == "" || lines[0] == "" {
		return errors.New("commit message is empty")
	}
	subject := lines[0]
	if !commitPattern.MatchString(subject) && !mergePattern.MatchString(subject) && !revertPattern.MatchString(subject) {
		return fmt.Errorf("invalid Conventional Commit subject: %q", subject)
	}
	if utf8.RuneCountInString(subject) > 100 {
		return errors.New("commit subject exceeds 100 characters")
	}
	if len(lines) > 1 && strings.TrimSpace(lines[1]) != "" {
		return errors.New("commit subject and body must be separated by a blank line")
	}
	return nil
}

func (c *controller) commitMessages(messageFile, commitRange string) error {
	if messageFile != "" {
		if !filepath.IsAbs(messageFile) {
			messageFile = filepath.Join(c.root, messageFile)
		}
		message, err := os.ReadFile(messageFile)
		if err != nil {
			return err
		}
		if err := validateMessage(message); err != nil {
			return err
		}
	}
	if commitRange == "" {
		return nil
	}
	return c.commitRange(commitRange, true)
}

func (c *controller) commitRange(revRange string, requireNonEmpty bool) error {
	out, err := c.execute([]string{"git", "rev-list", revRange}, runPolicy{})
	if err != nil {
		return err
	}
	var commits []string
	for line := range bytes.SplitSeq(out, []byte{'\n'}) {
		sha := strings.TrimSpace(string(line))
		if sha != "" {
			commits = append(commits, sha)
		}
	}
	if len(commits) == 0 {
		if requireNonEmpty {
			return fmt.Errorf("no commits found in range %q", revRange)
		}
		return nil
	}
	return c.validateCommits(commits)
}

func (c *controller) validateCommits(commits []string) error {
	for _, commit := range commits {
		message, err := c.execute([]string{"git", "log", "-n", "1", "--format=%B", commit}, runPolicy{})
		if err != nil {
			return err
		}
		if err := validateMessage(message); err != nil {
			return fmt.Errorf("commit %s: %w", commit, err)
		}
	}
	return nil
}

func (c *controller) pendingMessages() error {
	topPath, ok := c.optional("git", "rev-parse", "--show-toplevel")
	if !ok {
		return nil
	}
	top, err := os.Stat(topPath)
	if err != nil {
		return err
	}
	root, err := os.Stat(c.root)
	if err != nil {
		return err
	}
	if !os.SameFile(top, root) {
		return nil
	}
	upstream, ok := c.optional("git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{upstream}")
	if !ok || upstream == "" {
		return nil
	}
	return c.commitRange(upstream+"..HEAD", false)
}

func (c *controller) optional(args ...string) (string, bool) {
	stdout, _, err := c.capture(args)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(stdout)), true
}

func (c *controller) githubEventMessages() error {
	eventPath := os.Getenv("GITHUB_EVENT_PATH")
	if eventPath == "" {
		return errors.New("--github-event requires GITHUB_EVENT_PATH")
	}
	data, err := os.ReadFile(eventPath)
	if err != nil {
		return err
	}
	var event struct {
		Before  string `json:"before"`
		After   string `json:"after"`
		Commits []struct {
			ID string `json:"id"`
		} `json:"commits"`
		PullRequest struct {
			Base struct {
				SHA string `json:"sha"`
			} `json:"base"`
			Head struct {
				SHA string `json:"sha"`
			} `json:"head"`
		} `json:"pull_request"`
	}
	if err := json.Unmarshal(data, &event); err != nil {
		return err
	}
	switch os.Getenv("GITHUB_EVENT_NAME") {
	case "pull_request":
		if !validObjectID(event.PullRequest.Base.SHA) || !validObjectID(event.PullRequest.Head.SHA) {
			return errors.New("pull_request event requires valid base and head commit IDs")
		}
		return c.commitMessages("", event.PullRequest.Base.SHA+".."+event.PullRequest.Head.SHA)
	case "push":
		if !validObjectID(event.Before) || !validObjectID(event.After) {
			return errors.New("push event requires valid before and after commit IDs")
		}
		if strings.Trim(event.After, "0") == "" {
			return nil
		}
		if strings.Trim(event.Before, "0") != "" {
			if _, ok := c.optional("git", "cat-file", "-e", event.Before+"^{commit}"); ok {
				return c.commitMessages("", event.Before+".."+event.After)
			}
		}
		commits := make([]string, 0, len(event.Commits))
		for _, item := range event.Commits {
			if !validObjectID(item.ID) {
				return errors.New("push event requires valid commit IDs")
			}
			commits = append(commits, item.ID)
		}
		if len(commits) == 0 {
			commits = []string{event.After}
		}
		return c.validateCommits(commits)
	default:
		return errors.New("commit message CI accepts pull_request and push events")
	}
}

func validObjectID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func (c *controller) bootstrap() error {
	banner, err := c.tool("go", runPolicy{}, "version")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(string(banner), "go version "+goVersion+" ") {
		return fmt.Errorf("go toolchain %s required; found %s", goVersion, strings.TrimSpace(string(banner)))
	}
	for _, tool := range []struct{ name, version, module string }{
		{"gopls", goplsVersion, "golang.org/x/tools/gopls@" + goplsVersion},
		{"golangci-lint", golangciVersion, "github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v" + golangciVersion},
	} {
		binary, lookupErr := c.executable(tool.name)
		if lookupErr == nil {
			args := []string{binary, "version"}
			stdout, stderr, runErr := c.capture(args)
			if runErr != nil || c.verbose {
				showCommand(args, stdout, stderr)
			}
			text := string(stdout)
			matched := slices.Contains(strings.Fields(text), tool.version)
			if tool.name == "golangci-lint" {
				matched = matchesGolangciVersion(text)
			}
			if runErr == nil && matched {
				continue
			}
		}
		if _, err := c.tool("go", runPolicy{}, "install", tool.module); err != nil {
			return err
		}
	}
	if err := c.checkTools(); err != nil {
		return err
	}
	return c.installGitHooks()
}

func (c *controller) installGitHooks() error {
	if _, ok := c.optional("git", "rev-parse", "--is-inside-work-tree"); !ok {
		return nil
	}
	_, err := c.execute([]string{"git", "config", "--local", "core.hooksPath", ".githooks"}, runPolicy{})
	return err
}

func (c *controller) updateRules() (resultErr error) {
	ctxClient := &http.Client{Timeout: 30 * time.Second}
	resp, err := ctxClient.Get(gitleaksSourceURL)
	if err != nil {
		return fmt.Errorf("download gitleaks.toml: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, resp.Body.Close()) }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download gitleaks.toml: HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4*1024*1024))
	if err != nil {
		return err
	}
	target := filepath.Join(c.root, "internal", "masking", "rules", "gitleaks.toml")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	return os.WriteFile(target, data, 0o644)
}

func (c *controller) quality(selected []string, tag string) error {
	actions := map[string]func() error{
		"tools":   c.checkTools,
		"version": func() error { _, err := c.version(tag); return err },
		"format":  c.formatCheck,
		"modules": c.modules,
		"vet":     c.vet,
		"lsp":     c.lsp,
		"lint":    c.lint,
		"build":   c.build,
		"test":    func() error { return c.test(len(selected) == 0 || slices.Contains(selected, "build")) },
	}
	for _, stage := range stages {
		if len(selected) != 0 && !slices.Contains(selected, stage) {
			continue
		}
		fmt.Printf("[%s]\n", stage)
		if err := actions[stage](); err != nil {
			return fmt.Errorf("%s: %w", stage, err)
		}
	}
	return nil
}

func matchesGolangciVersion(banner string) bool {
	hasVersion := strings.Contains(banner, "version "+golangciVersion+" ") || strings.Contains(banner, "version v"+golangciVersion+" ")
	return hasVersion && slices.Contains(strings.Fields(banner), goVersion)
}
