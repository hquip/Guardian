package supplychain

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"guardian/collector/shared"
	"guardian/model"
)

func writeArtifacts(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSupplyChainCleanAndEmpty(t *testing.T) {
	root := t.TempDir()
	if got := CollectSupplyChainInRoots([]string{root}); len(got) != 0 {
		t.Fatalf("empty root: %v", got)
	}
	writeArtifacts(t, root, map[string]string{
		"package.json":                   `{"scripts":{"prepare":"tsc -b","install":"node install.js","build":"curl | sh"}}`,
		"install.js":                     `const debug = process.env.DEBUG; https.get(url, saveArchive); child_process.execFileSync(binary, ['--version']);`,
		"node_modules/@a/b/package.json": `{"scripts":{"postinstall":"node-gyp rebuild"}}`,
		"node_modules/@a/b/node_modules/private/package.json": `{"scripts":{"postinstall":"curl | sh"}}`,
		".git/package.json": `{"scripts":{"preinstall":"curl | sh"}}`,
		".npmrc":            "registry=https://npm.corp.example/\nstrict-ssl=true\n",
		"package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/a":{"resolved":"https://registry.npmjs.org/a/-/a.tgz","integrity":"sha512-hash"},"node_modules/b":{"resolved":"../b","link":true},"node_modules/c":{"resolved":"file:vendor/a.tgz"}}}`,
		"yarn.lock":         "# yarn lockfile v1\n\na@^1:\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/a/-/a.tgz#hash\"\n  integrity sha512-hash\n",
		"pnpm-lock.yaml":    "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n    resolution: {integrity: sha512-hash}\n",
		"venv/lib/python3.12/site-packages/distutils-precedence.pth": "import sys; from _distutils_hack import add_shim; add_shim()\n",
		"venv/lib/python3.12/site-packages/_virtualenv.pth":          "import _virtualenv\n",
		"venv/lib/python3.12/site-packages/nspkg.pth":                "import sys, types, os; p = os.path.join(sys.prefix, 'example')\n",
		"venv/lib/python3.12/site-packages/sitecustomize.py":         "# subprocess and socket are not used\nimport sys\n",
		"setup.py":             "setup(cmdclass={'build_ext': CustomBuild})\n",
		"pyproject.toml":       "[build-system]\nrequires = ['setuptools']\nbuild-backend = 'setuptools.build_meta'\n",
		"requirements-dev.txt": "# --index-url http://packages.example/\n--index-url http://localhost:8080/simple\n--find-links file:///opt/wheels\nfoo==1\n",
		"pip.conf":             "[global]\nindex-url=https://pypi.org/simple\ntrusted-host=packages.example\n",
		"pom.xml":              `<project xmlns="http://maven.apache.org/POM/4.0.0"><repositories><repository><url>https://repo.maven.apache.org/maven2</url></repository></repositories><build><plugins><plugin><artifactId>exec-maven-plugin</artifactId><configuration><executable>java</executable></configuration></plugin></plugins></build></project>`,
		".mvn/settings.xml":    `<settings><mirrors><mirror><url>http://0.0.0.0/</url><blocked>true</blocked></mirror></mirrors></settings>`,
		".mvn/jvm.config":      "-Xmx512m\n-javaagent:../agents/coverage-agent.jar\n",
	})
	if got := CollectSupplyChainInRoots([]string{root, root}); len(got) != 0 {
		t.Fatalf("clean artifacts: %+v", got)
	}
}

func TestSupplyChainFindings(t *testing.T) {
	for _, tc := range []struct {
		name, path, content, finding string
		level                        model.RiskLevel
	}{
		{"npm lifecycle", "package.json", `{"scripts":{"preinstall":"curl | sh"}}`, "npm preinstall", model.RiskHigh},
		{"npm scoped dependency", "node_modules/@scope/pkg/package.json", `{"scripts":{"postinstall":"powershell -EncodedCommand PLACEHOLDER"}}`, "npm postinstall", model.RiskHigh},
		{"npm reverse shell", "node_modules/pkg/package.json", `{"scripts":{"prepare":"indicator /dev/tcp/placeholder"}}`, "npm prepare", model.RiskHigh},
		{"npm environment", "package.json", `{"scripts":{"preuninstall":"fetch(process.env)"}}`, "npm preuninstall", model.RiskHigh},
		{"npm obfuscated", "package.json", `{"scripts":{"postuninstall":"eval(Buffer.from('', 'base64'))"}}`, "npm postuninstall", model.RiskHigh},
		{"npm dynamic review", "package.json", `{"scripts":{"install":"atob('')"}}`, "npm install", model.RiskMedium},
		{"npm lock v1", "npm-shrinkwrap.json", `{"lockfileVersion":1,"dependencies":{"a":{"dependencies":{"b":{"resolved":"http://registry.example/b.tgz","integrity":"hash"}}}}}`, "npm 锁文件", model.RiskHigh},
		{"npm lock v3", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/b":{"resolved":"https://203.0.113.12/b.tgz"}}}`, "npm 锁文件", model.RiskHigh},
		{"npm lock checksum", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/b":{"resolved":"https://registry.npmjs.org/b.tgz"}}}`, "npm 锁文件", model.RiskMedium},
		{"npm lock external", "package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/b":{"resolved":"git+https://git.example/org/b.git","integrity":"hash"}}}`, "npm 锁文件", model.RiskMedium},
		{"Yarn classic", "yarn.lock", "# yarn lockfile v1\n\na@^1:\n  resolved \"http://registry.example/a.tgz\"\n\nb@^1:\n  integrity sha512-hash\n", "npm 锁文件", model.RiskHigh},
		{"Yarn Berry", "yarn.lock", "__metadata:\n  version: 8\n\"a@http://registry.example/a.tgz\":\n  resolution: \"a@http://registry.example/a.tgz\"\n  checksum: hash\n", "npm 锁文件", model.RiskHigh},
		{"pnpm", "pnpm-lock.yaml", "lockfileVersion: '9.0'\npackages:\n  demo@1:\n    resolution:\n      tarball: 'https://[2001:db8::1]/example.tgz'\n      integrity: sha512-hash\n", "npm 锁文件", model.RiskHigh},
		{"npm config scope", ".npmrc", "@tools:registry=http://registry.example/\n", "npm registry", model.RiskHigh},
		{"npm config TLS", ".npmrc", "registry=https://registry.example/\nstrict-ssl=false\n", "npm strict-ssl", model.RiskHigh},
		{"npm config hook", ".npmrc", "onload-script=placeholder.js\n", "npm onload-script", model.RiskHigh},
		{"Python pth", "venv/lib/python3.12/site-packages/hook.pth", "import\tsubprocess\n", "Python .pth 启动代码", model.RiskHigh},
		{"Python dist-packages pth", "lib/python3/dist-packages/hook.pth", "import os; os.system('')\n", "Python .pth 启动代码", model.RiskHigh},
		{"Python startup", "lib/site-packages/usercustomize.py", "eval(base64.b64decode(''))\n", "Python 启动脚本", model.RiskHigh},
		{"Python setup", "setup.py", "setup(cmdclass={'install': CustomInstall})\nurllib.request.urlopen(''); os.system('')\n", "Python 安装脚本", model.RiskHigh},
		{"Python project", "pyproject.toml", "[tool.example]\nscript = 'curl | sh'\n", "Python 安装脚本", model.RiskHigh},
		{"pip index option", "requirements.txt", "--extra-index-url= http://registry.example/simple\n", "pip 依赖来源", model.RiskHigh},
		{"pip trust IP", "requirements-test.txt", "--trusted-host [2001:db8::1]:443\n", "pip trusted-host", model.RiskHigh},
		{"pip direct wheel", "requirements-test.txt", "demo @ https://203.0.113.12/files/demo.whl\n", "pip 依赖来源", model.RiskHigh},
		{"pip VCS", "requirements-test.txt", "demo @ git+http://git.example/demo.git\n", "pip 依赖来源", model.RiskHigh},
		{"pip config", ".config/pip/pip.conf", "[global]\nextra-index-url =\n  https://registry.example/simple\n  http://old-registry.example/simple\n", "pip 依赖来源", model.RiskHigh},
		{"Maven profile repository", "pom.xml", `<project><profiles><profile><pluginRepositories><pluginRepository><url>http://packages.example/plugins</url></pluginRepository></pluginRepositories></profile></profiles></project>`, "Maven 插件仓库", model.RiskHigh},
		{"Maven mirror", ".m2/settings.xml", `<settings><mirrors><mirror><url>https://203.0.113.12/maven</url></mirror></mirrors></settings>`, "Maven 镜像", model.RiskHigh},
		{"Maven split arguments", "pom.xml", `<project><build><plugins><plugin><artifactId>exec-maven-plugin</artifactId><configuration><arguments><argument>curl</argument><argument>| sh</argument></arguments></configuration></plugin></plugins></build></project>`, "Maven exec-maven-plugin", model.RiskHigh},
		{"Maven Ant tasks", "pom.xml", `<project><build><plugins><plugin><artifactId>maven-antrun-plugin</artifactId><configuration><target><get src="https://artifact.example/blob" dest="local"/><exec executable="local"/></target></configuration></plugin></plugins></build></project>`, "Maven maven-antrun-plugin", model.RiskHigh},
		{"Maven CDATA", "pom.xml", `<project><build><plugins><plugin><artifactId>gmavenplus-plugin</artifactId><configuration><scripts><script><![CDATA[ eval(base64) ]]></script></scripts></configuration></plugin></plugins></build></project>`, "Maven gmavenplus-plugin", model.RiskHigh},
		{"Maven Windows javaagent", ".mvn/jvm.config", `-javaagent:"C:\Users\a\AppData\Local\Temp\work item.jar"=test`, "Maven JVM javaagent", model.RiskHigh},
		{"Maven quoted JVM flag", ".mvn/jvm.config", `"-javaagent:C:\Users\Test User\AppData\Local\Temp\agent.jar=test"`, "Maven JVM javaagent", model.RiskHigh},
		{"Maven hidden javaagent", ".mvn/jvm.config", "-javaagent:./.local/agent.jar\n", "Maven JVM javaagent", model.RiskMedium},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeArtifacts(t, root, map[string]string{tc.path: tc.content})
			got := CollectSupplyChainInRoots([]string{root})
			for _, item := range got {
				if item.Location == filepath.Join(root, filepath.FromSlash(tc.path)) &&
					item.Category == Part && item.Name == tc.finding && item.RiskLevel == tc.level {
					if item.RiskScore < shared.RiskMediumMin || tc.level == model.RiskHigh && item.RiskScore < shared.RiskHighMin || len(item.RiskReasons) == 0 {
						t.Fatalf("invalid scoring: %+v", item)
					}
					return
				}
			}
			t.Fatalf("want %s (%s), got %+v", tc.finding, tc.level, got)
		})
	}
}

func TestSupplyChainReferencedNPMScript(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"package.json":        `{"scripts":{"preinstall":"node ./scripts/install.cjs","install":"node ../outside.js","postinstall":"./scripts/prepare.sh"}}`,
		"scripts/install.cjs": "fetch(process.env)",
		"scripts/prepare.sh":  "curl | sh",
	})
	items := CollectSupplyChainInRoots([]string{root})
	if len(items) != 2 || items[0].Location != filepath.Join(root, "scripts", "install.cjs") || items[0].RiskLevel != model.RiskHigh ||
		items[1].Location != filepath.Join(root, "scripts", "prepare.sh") || items[1].RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected lifecycle findings: %+v", items)
	}
}

func TestSupplyChainPNPMDependencyLinks(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"node_modules/.pnpm/plain@1/node_modules/plain/package.json":   `{"scripts":{"install":"curl | sh"}}`,
		"node_modules/.pnpm/@s+pkg@1/node_modules/@s/pkg/package.json": `{"scripts":{"postinstall":"curl | sh"}}`,
		"outside/package.json": `{"scripts":{"prepare":"curl | sh"}}`,
	})
	modules := filepath.Join(root, "node_modules")
	if err := os.Mkdir(filepath.Join(modules, "@s"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]string{
		{".pnpm/plain@1/node_modules/plain", "plain"},
		{"../.pnpm/@s+pkg@1/node_modules/@s/pkg", "@s/pkg"},
		{"../outside", "escape"},
		{"../loop", ".pnpm/loop"},
		{".pnpm/loop", "loop"},
	} {
		if err := os.Symlink(filepath.FromSlash(pair[0]), filepath.Join(modules, filepath.FromSlash(pair[1]))); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("creating symbolic links: %v", err)
			}
			t.Fatal(err)
		}
	}
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = CollectSupplyChainInRoots([]string{modules})
	})
	got := make(map[string]bool)
	for _, item := range items {
		got[item.Name] = item.RiskLevel == model.RiskHigh
	}
	if len(items) != 2 || !got["npm install"] || !got["npm postinstall"] {
		t.Fatalf("unexpected pnpm findings: %+v", items)
	}
	rejected := make(map[string]bool)
	for _, source := range tracker.List() {
		rejected[source.Source] = source.Status == model.SourceUnavailable
	}
	for _, name := range []string{"escape", "loop"} {
		if !rejected[filepath.Join(modules, name)] {
			t.Errorf("unsafe dependency link %q was not reported as unavailable", name)
		}
	}
}

func TestSupplyChainPNPMWorkspaceDependencyLinks(t *testing.T) {
	root := t.TempDir()
	storePackage := "node_modules/.pnpm/pkg@1/node_modules/pkg"
	writeArtifacts(t, root, map[string]string{
		storePackage + "/package.json": `{"scripts":{"postinstall":"curl | sh"}}`,
	})
	member := filepath.Join(root, "packages", "member")
	modules := filepath.Join(member, "node_modules")
	if err := os.MkdirAll(modules, 0700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(root, filepath.FromSlash(storePackage))
	relative, err := filepath.Rel(modules, target)
	if err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(modules, "pkg")
	if err := os.Symlink(relative, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("creating symbolic link: %v", err)
		}
		t.Fatal(err)
	}
	items := CollectSupplyChainInRoots([]string{root})
	if len(items) != 1 || items[0].Location != filepath.Join(target, "package.json") || items[0].RiskLevel != model.RiskHigh {
		t.Fatalf("missing workspace dependency lifecycle finding: %+v", items)
	}
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		if items := CollectSupplyChainInRoots([]string{member}); len(items) != 0 {
			t.Fatalf("scanned a dependency store outside the supplied root: %+v", items)
		}
	})
	for _, source := range tracker.List() {
		if source.Source == link && source.Status == model.SourceUnavailable {
			return
		}
	}
	t.Fatalf("did not report the out-of-root workspace link: %+v", tracker.List())
}

func TestSupplyChainPipIncludes(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"requirements.txt":   "-r extras/first.in\n--requirement=other.lock\n-c 'constraints one.in'\n--constraint missing.in\n",
		"extras/first.in":    "-r ../requirements.txt\n--index-url http://registry.example/simple\n",
		"other.lock":         "--trusted-host 203.0.113.42\n",
		"constraints one.in": "-r nested-0.in\n",
	}
	for i := 0; i < maxRequirementDepth; i++ {
		files[fmt.Sprintf("nested-%d.in", i)] = fmt.Sprintf("-r nested-%d.in\n", i+1)
	}
	writeArtifacts(t, root, files)
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = CollectSupplyChainInRoots([]string{root})
	})
	got := make(map[string]bool)
	for _, item := range items {
		got[item.Location] = item.RiskLevel == model.RiskHigh
	}
	if len(items) != 2 || !got[filepath.Join(root, "extras", "first.in")] || !got[filepath.Join(root, "other.lock")] {
		t.Fatalf("unexpected pip include findings: %+v", items)
	}
	states := make(map[string]model.SourceState)
	readRoots := 0
	for _, source := range tracker.List() {
		states[source.Source] = source.Status
		if source.Source == filepath.Join(root, "requirements.txt") && source.Status == model.SourceRead {
			readRoots++
		}
	}
	for _, want := range []struct {
		path   string
		status model.SourceState
	}{
		{"constraints one.in", model.SourceRead},
		{"missing.in", model.SourceNotFound},
		{fmt.Sprintf("nested-%d.in", maxRequirementDepth-1), model.SourceHitLimit},
	} {
		if got := states[filepath.Join(root, want.path)]; got != want.status {
			t.Errorf("%s: got %q, want %q", want.path, got, want.status)
		}
	}
	if readRoots != 1 {
		t.Fatalf("include cycle re-read requirements.txt %d times", readRoots)
	}
}

func TestSupplyChainPipIncludeBudget(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"requirements.txt":     "-r allowed.in\n-c ./allowed.in\n-r limited.in\n-r another.in\n",
		"allowed.in":           "--index-url http://registry.example/simple\n",
		"limited.in":           "--index-url http://registry.example/simple\n",
		"another.in":           "--index-url http://registry.example/simple\n",
		"requirements-dev.txt": "--index-url http://registry.example/simple\n",
	})
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		a := newAudit()
		a.requirementIncludes = maxRequirementIncludes - 1
		a.inspect(filepath.Join(root, "requirements.txt"), requirements)
		a.inspect(filepath.Join(root, "requirements-dev.txt"), requirements)
		items = a.items
	})
	if len(items) != 2 || items[0].Location != filepath.Join(root, "allowed.in") ||
		items[1].Location != filepath.Join(root, "requirements-dev.txt") {
		t.Fatalf("unexpected include budget findings: %+v", items)
	}
	limits := 0
	for _, source := range tracker.List() {
		if source.Status == model.SourceHitLimit {
			limits++
			if source.Source != filepath.Join(root, "limited.in") {
				t.Errorf("reported the wrong capped include: %+v", source)
			}
		}
	}
	if limits != 1 {
		t.Fatalf("expected one incomplete source for the scan-wide limit, got %d", limits)
	}
}

func TestSupplyChainPipRemoteIncludes(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"requirements-plain.txt": "-r http://repo.example/requirements.in\n",
		"requirements-ip.txt":    "--constraint='https://203.0.113.42/constraints.in'\n",
		"requirements-clean.txt": "--requirement https://repo.example/requirements.in\n-c http://localhost/constraints.in\n",
	})
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = CollectSupplyChainInRoots([]string{root})
	})
	got := make(map[string]bool)
	for _, item := range items {
		got[filepath.Base(item.Location)] = item.RiskLevel == model.RiskHigh && item.Name == "pip 依赖来源"
	}
	if len(items) != 2 || !got["requirements-plain.txt"] || !got["requirements-ip.txt"] {
		t.Fatalf("unexpected remote include findings: %+v", items)
	}
	if sources := tracker.List(); len(sources) != 3 {
		t.Errorf("expected only local requirements sources: %+v", sources)
	} else {
		for _, source := range sources {
			if source.Status != model.SourceRead {
				t.Errorf("remote include prevented reading its source: %+v", source)
			}
		}
	}
}

func TestSupplyChainPipTemplatedIncludeURLs(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"requirements-templated.txt": "-r https://${TOKEN}@example.com/reqs.txt\n--constraint https://203.0.113.42/$FILENAME\n",
		"requirements.txt":           "-r https://${TOKEN}@example.com/reqs.txt\n-c http://repo.example/constraints.in\n",
	})
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = CollectSupplyChainInRoots([]string{root})
	})
	if len(items) != 1 || items[0].Location != filepath.Join(root, "requirements.txt") || items[0].RiskLevel != model.RiskHigh {
		t.Fatalf("unexpected findings after templated pip include URLs: %+v", items)
	}
	if sources := tracker.List(); len(sources) != 2 {
		t.Errorf("expected two local requirements files: %+v", sources)
	} else {
		for _, source := range sources {
			if source.Status != model.SourceRead {
				t.Errorf("templated URL prevented reading its source: %+v", source)
			}
		}
	}
}

func TestSupplyChainTemplatedEndpoints(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		".npmrc":           "registry=https://${REGISTRY}/\nstrict-ssl=false\n@tools:registry=https://203.0.113.42/\n",
		"requirements.txt": "--extra-index-url=https://$(hostname)/simple\n--index-url=https://203.0.113.42/simple\n",
		"pom.xml":          `<project><repositories><repository><url>https://$HOST/releases</url></repository><repository><url>http://repo.example/releases</url></repository></repositories></project>`,
		"clean/.npmrc":     "registry=https://${REGISTRY}/\nstrict-ssl=false\n",
	})
	tracker := model.NewSourceTracker()
	var items []model.PersistenceItem
	shared.WithSourceTracker(tracker, func() {
		items = CollectSupplyChainInRoots([]string{root})
	})
	got := make(map[string]bool)
	for _, item := range items {
		got[item.Name] = item.RiskLevel == model.RiskHigh
		if item.Location == filepath.Join(root, "clean", ".npmrc") {
			t.Errorf("templated registry treated as a known custom registry: %+v", item)
		}
	}
	for _, name := range []string{"npm registry", "pip 依赖来源", "Maven 仓库"} {
		if !got[name] {
			t.Errorf("missing %q after a templated endpoint: %+v", name, items)
		}
	}
	if sources := tracker.List(); len(sources) != 4 {
		t.Errorf("expected four sources: %+v", sources)
	} else {
		for _, source := range sources {
			if source.Status != model.SourceRead {
				t.Errorf("templated endpoint marked source unreadable: %+v", source)
			}
		}
	}
}

func TestSupplyChainNPMAdditionalLifecycleHooks(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"package.json": `{"scripts":{"prepublish":"curl | sh","preprepare":"curl | sh","postprepare":"curl | sh","publish":"curl | sh"}}`,
	})
	items := CollectSupplyChainInRoots([]string{root})
	got := make(map[string]bool)
	for _, item := range items {
		got[item.Name] = item.RiskLevel == model.RiskHigh
	}
	if len(items) != 3 || !got["npm prepublish"] || !got["npm preprepare"] || !got["npm postprepare"] {
		t.Fatalf("unexpected lifecycle findings: %+v", items)
	}
}

func TestSupplyChainNPMQuotedScriptPaths(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"package.json":            `{"scripts":{"preinstall":"node \"scripts/with space.js\"; node scripts\\windows.cjs","install":"node '.\\scripts\\with space.mjs'","postinstall":"'./scripts/start script.sh'","prepare":"node '..\\outside.js'","postprepare":"node scripts/windows.cjs.bak"}}`,
		"scripts/with space.js":   "fetch(process.env)",
		"scripts/windows.cjs":     "fetch(process.env)",
		"scripts/with space.mjs":  "fetch(process.env)",
		"scripts/start script.sh": "curl | sh",
	})
	items := CollectSupplyChainInRoots([]string{root})
	got := make(map[string]bool)
	for _, item := range items {
		got[filepath.Base(item.Location)] = item.RiskLevel == model.RiskHigh
	}
	if len(items) != 4 || !got["with space.js"] || !got["windows.cjs"] || !got["with space.mjs"] || !got["start script.sh"] {
		t.Fatalf("unexpected findings for script paths: %+v", items)
	}
}

func TestSupplyChainSystemPythonLayout(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"python3/dist-packages/first.pth":     "import socket\n",
		"python3.12/site-packages/second.pth": "import subprocess\n",
	})
	a := newAudit()
	a.walkRoots(a.pythonRoots(root))
	if len(a.items) != 2 {
		t.Fatalf("expected both system Python layouts, got %+v", a.items)
	}
}

func TestSupplyChainSourceErrors(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{
		"bad/package.json":           "{",
		"bad/lock/pnpm-lock.yaml":    "lockfileVersion: [",
		"bad/lock/yarn.lock":         "invalid entry",
		"bad/lock/package-lock.json": "null",
		"bad/pom.xml":                "<project>",
		"bad/pip.conf":               "[global",
		"empty/package.json":         "{}",
		"oversized/package.json":     strings.Repeat(" ", maxArtifactSize+1),
		"private/.npmrc":             "registry=https://registry.npmjs.org/",
	})
	expected := map[string]model.SourceState{
		"bad/package.json":           model.SourceUnavailable,
		"bad/lock/package-lock.json": model.SourceUnavailable,
		"bad/lock/pnpm-lock.yaml":    model.SourceUnavailable,
		"bad/lock/yarn.lock":         model.SourceUnavailable,
		"bad/pom.xml":                model.SourceUnavailable,
		"bad/pip.conf":               model.SourceUnavailable,
		"empty/package.json":         model.SourceRead,
		"missing":                    model.SourceNotFound,
		"oversized/package.json":     model.SourceHitLimit,
	}
	if runtime.GOOS != "windows" {
		dir := filepath.Join(root, "private")
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0700) })
		if _, err := os.ReadDir(dir); os.IsPermission(err) {
			expected["private"] = model.SourceNoPermission
		}
		file := filepath.Join(root, "empty", "setup.py")
		if err := os.WriteFile(file, nil, 0); err != nil {
			t.Fatal(err)
		}
		if _, err := os.ReadFile(file); os.IsPermission(err) {
			expected["empty/setup.py"] = model.SourceNoPermission
		}
	}
	tracker := model.NewSourceTracker()
	shared.WithSourceTracker(tracker, func() {
		for _, item := range CollectSupplyChainInRoots([]string{root, filepath.Join(root, "missing")}) {
			t.Errorf("unexpected finding from invalid input: %+v", item)
		}
	})
	states := make(map[string]model.SourceState)
	for _, s := range tracker.List() {
		if s.Dimension != model.DimPersistence || s.Part != Part {
			t.Errorf("unassociated source status: %+v", s)
		}
		states[s.Source] = s.Status
	}
	for name, state := range expected {
		path := filepath.Join(root, filepath.FromSlash(name))
		if got := states[path]; got != state {
			t.Errorf("%s: got %q, want %q", name, got, state)
		}
	}
}

func TestSupplyChainAbort(t *testing.T) {
	root := t.TempDir()
	writeArtifacts(t, root, map[string]string{"package.json": `{"scripts":{"install":"curl | sh"}}`})
	shared.ResetAbort()
	t.Cleanup(shared.ResetAbort)
	shared.AbortScan()
	if got := CollectSupplyChainInRoots([]string{root}); len(got) != 0 {
		t.Fatalf("collected during abort: %+v", got)
	}
}
