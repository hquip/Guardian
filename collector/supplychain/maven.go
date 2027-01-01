package supplychain

import (
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"strings"

	"guardian/collector/shared"
)

type mavenRepository struct {
	URL     string `xml:"url"`
	Blocked bool   `xml:"blocked"`
}

type mavenPlugin struct {
	ArtifactID string `xml:"artifactId"`
	Contents   string `xml:",innerxml"`
}

type mavenConfig struct {
	XMLName            xml.Name
	Repositories       []mavenRepository `xml:"repositories>repository"`
	PluginRepositories []mavenRepository `xml:"pluginRepositories>pluginRepository"`
	Mirrors            []mavenRepository `xml:"mirrors>mirror"`
	Plugins            []mavenPlugin     `xml:"build>plugins>plugin"`
	ManagedPlugins     []mavenPlugin     `xml:"build>pluginManagement>plugins>plugin"`
	Profiles           []mavenConfig     `xml:"profiles>profile"`
}

func (a *audit) mavenXML(path string, kind artifactKind, text string) error {
	decoder := xml.NewDecoder(strings.NewReader(text))
	var config mavenConfig
	if err := decoder.Decode(&config); err != nil {
		return err
	}
	if kind == mavenPOM && config.XMLName.Local != "project" ||
		kind == mavenSettings && config.XMLName.Local != "settings" {
		return errors.New("unexpected Maven XML document")
	}
	for {
		tok, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		switch val := tok.(type) {
		case xml.Comment, xml.ProcInst:
			continue
		case xml.CharData:
			if strings.TrimSpace(string(val)) == "" {
				continue
			}
		}
		return errors.New("unexpected trailing Maven XML data")
	}
	return a.mavenConfig(path, &config)
}

func (a *audit) mavenConfig(path string, config *mavenConfig) error {
	for _, section := range []struct {
		name   string
		values []mavenRepository
	}{
		{"仓库", config.Repositories}, {"插件仓库", config.PluginRepositories}, {"镜像", config.Mirrors},
	} {
		found := false
		for _, repository := range section.values {
			if repository.Blocked {
				continue
			}
			u, err := analyzeEndpoint(repository.URL)
			if err != nil {
				return err
			}
			found = found || u != nil && unsafeEndpoint(u)
		}
		if found {
			a.finding(path, "Maven "+section.name, shared.RiskHighMin, "配置使用明文 HTTP 或 IP 地址")
		}
	}
	for _, plugins := range [][]mavenPlugin{config.Plugins, config.ManagedPlugins} {
		for _, plugin := range plugins {
			id := strings.TrimSpace(plugin.ArtifactID)
			switch id {
			case "exec-maven-plugin", "maven-antrun-plugin", "gmavenplus-plugin", "groovy-maven-plugin", "wagon-maven-plugin":
				script, downloadsExecutable, err := mavenScript(plugin.Contents)
				if err != nil {
					return err
				}
				if downloadsExecutable {
					a.finding(path, "Maven "+id, shared.RiskHighMin, "插件下载并运行同一个文件")
				} else if score, reason := scriptRisk(script, true); score > 0 {
					a.finding(path, "Maven "+id, score, reason)
				}
			}
		}
	}
	for i := range config.Profiles {
		if err := a.mavenConfig(path, &config.Profiles[i]); err != nil {
			return err
		}
	}
	return nil
}

func mavenScript(contents string) (string, bool, error) {
	decoder := xml.NewDecoder(strings.NewReader(contents))
	var script strings.Builder
	downloads := make(map[string]bool)
	var programs []string
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			for _, program := range programs {
				if downloads[program] {
					return script.String(), true, nil
				}
			}
			return script.String(), false, nil
		}
		if err != nil {
			return "", false, err
		}
		switch value := token.(type) {
		case xml.StartElement:
			var source, dest string
			for _, attr := range value.Attr {
				script.WriteString(" ")
				script.WriteString(attr.Value)
				switch attr.Name.Local {
				case "src":
					source = strings.TrimSpace(attr.Value)
				case "dest":
					dest = strings.TrimSpace(attr.Value)
				case "executable":
					if value.Name.Local == "exec" && strings.TrimSpace(attr.Value) != "" {
						programs = append(programs, strings.TrimSpace(attr.Value))
					}
				}
			}
			if value.Name.Local == "get" && dest != "" && (strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://")) {
				downloads[dest] = true
			}
			script.WriteString(" ")
		case xml.CharData:
			script.Write(value)
		case xml.EndElement:
			script.WriteString(" ")
		}
	}
}

var (
	javaAgent = regexp.MustCompile(`(?i)(?:^|\s)(?:"-javaagent:([^"\r\n]+)"|'-javaagent:([^'\r\n]+)'|-javaagent:(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"']+)))`)
	agentTemp = regexp.MustCompile(`(?i)(?:^|/)(?:tmp|temp|dev/shm)(?:/|$)|%(?:temp|tmp)%|\$\{(?:java\.io\.tmpdir|env\.(?:temp|tmp|tmpdir))\}`)
)

func (a *audit) mavenJVM(path, text string) {
	for _, entry := range javaAgent.FindAllStringSubmatch(ignoreLine.ReplaceAllString(text, ""), -1) {
		agent := strings.ReplaceAll(strings.Join(entry[1:], ""), `\`, "/")
		agent, _, _ = strings.Cut(agent, "=")
		if agentTemp.MatchString(agent) {
			a.finding(path, "Maven JVM javaagent", shared.RiskHighMin, "JVM 代理来自临时目录")
			continue
		}
		i := strings.LastIndexByte(agent, '/')
		if i < 0 {
			continue
		}
		for component := range strings.SplitSeq(agent[:i], "/") {
			if strings.HasPrefix(component, ".") && component != "." && component != ".." {
				a.finding(path, "Maven JVM javaagent", shared.RiskMediumMin, "JVM 代理位于隐藏目录，需复核")
				break
			}
		}
	}
}
