package agent

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/karon-sh/karon/internal/model"
)

var (
	reAIModelFlag = regexp.MustCompile(`(?:--model(?:_name|_id|_path)?|-m)\s*=?\s*([^\s'"]+)`)
	reGGUFFile    = regexp.MustCompile(`([^\s/\\]+\.(?:gguf|safetensors|onnx|pt|pth|pkl))`)
)

// classifyAIRuntime detects live AI/LLM inference servers and vector databases:
// Ollama, vLLM, NVIDIA Triton, HuggingFace TGI, llama.cpp, LiteLLM, Qdrant, Milvus, Weaviate, ChromaDB.
func (c *ProcessCrawler) classifyAIRuntime(pi *model.ProcessInfo, exeBase, baseName, cmdline string, args []string) bool {
	lowCmd := strings.ToLower(cmdline)
	lowExe := strings.ToLower(exeBase)
	lowName := strings.ToLower(baseName)

	setAI := func(rt, fw, flag string) bool {
		c.inspectSimpleService(pi, rt, flag, args)
		pi.Framework = fw
		if modelID := ExtractAIModelIdentifier(cmdline, args); modelID != "" {
			pi.Entrypoint = modelID
			if pi.RuntimeDetail != "" {
				pi.RuntimeDetail += " · model=" + modelID
			} else {
				pi.RuntimeDetail = fw + " · model=" + modelID
			}
		}
		if detectGPUPresence() {
			pi.RuntimeDetail = strings.TrimSpace(pi.RuntimeDetail + " [GPU]")
		}
		return true
	}

	switch {
	case lowExe == "ollama" || lowName == "ollama":
		return setAI("ollama", "Ollama LLM Server", "--version")
	case lowExe == "tritonserver" || lowName == "tritonserver":
		return setAI("triton", "NVIDIA Triton Inference Server", "--version")
	case lowExe == "text-generation-launcher" || lowName == "text-generation-launcher" || lowExe == "text-generation-router":
		return setAI("tgi", "HuggingFace TGI", "--version")
	case lowExe == "llama-server" || lowName == "llama-server" || lowExe == "llama-cli":
		return setAI("llama-cpp", "llama.cpp Server", "--version")
	case lowExe == "qdrant" || lowName == "qdrant":
		return setAI("qdrant", "Qdrant Vector DB", "--version")
	case lowExe == "milvus" || lowName == "milvus":
		return setAI("milvus", "Milvus Vector DB", "--version")
	case lowExe == "weaviate" || lowName == "weaviate":
		return setAI("weaviate", "Weaviate Vector DB", "--version")
	case strings.Contains(lowCmd, "vllm.entrypoints") || lowExe == "vllm" || lowName == "vllm":
		return setAI("vllm", "vLLM Inference Engine", "--version")
	case strings.Contains(lowCmd, "litellm") && (strings.Contains(lowCmd, "--port") || strings.Contains(lowCmd, "--config") || lowExe == "litellm"):
		return setAI("litellm", "LiteLLM AI Proxy", "--version")
	case strings.Contains(lowCmd, "chromadb") || (lowExe == "chroma" && strings.Contains(lowCmd, "run")):
		return setAI("chromadb", "ChromaDB Vector DB", "--version")
	}
	return false
}

// ExtractAIModelIdentifier passively extracts a served LLM/ML model name or weight filename from CLI args.
func ExtractAIModelIdentifier(cmdline string, args []string) string {
	// Pass 1: explicit long flags (--model, --model-id, --model-path, --model-repository) always win
	// over short `-m`, because `python3 -m vllm.entrypoints... --model org/model` uses `-m` for Python module!
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "--model" || a == "--model-id" || a == "--model-path" || a == "--model-repository") && i+1 < len(args) {
			return strings.TrimSpace(args[i+1])
		}
		for _, pref := range []string{"--model=", "--model-id=", "--model-path=", "--model-repository="} {
			if strings.HasPrefix(a, pref) {
				return strings.TrimSpace(strings.TrimPrefix(a, pref))
			}
		}
	}
	// Pass 2: short `-m` flag when NOT invoked via python -m <module>
	isPython := len(args) > 0 && strings.HasPrefix(strings.ToLower(filepath.Base(args[0])), "python")
	if !isPython {
		for i := 0; i < len(args)-1; i++ {
			if args[i] == "-m" {
				return strings.TrimSpace(args[i+1])
			}
		}
	}
	if m := reAIModelFlag.FindStringSubmatch(cmdline); len(m) == 2 {
		val := strings.TrimSpace(m[1])
		if !strings.HasPrefix(strings.ToLower(val), "vllm.") {
			return val
		}
	}
	if m := reGGUFFile.FindStringSubmatch(cmdline); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return ""
}

func detectGPUPresence() bool {
	if _, err := os.Stat("/dev/nvidia0"); err == nil {
		return true
	}
	if v := strings.TrimSpace(os.Getenv("CUDA_VISIBLE_DEVICES")); v != "" && v != "-1" && v != "none" {
		return true
	}
	return false
}

// ExtractMLBOMComponents emits CycloneDX 1.5 `machine-learning-model` components for live AI/LLM
// inference processes and served model weight artifacts (.gguf, .safetensors, .onnx, .pt, .pkl).
func ExtractMLBOMComponents(procs []model.ProcessInfo) []model.CycloneDXComponent {
	var comps []model.CycloneDXComponent
	seen := map[string]bool{}
	for _, p := range procs {
		if !isAIRuntime(p.Runtime) {
			continue
		}
		modelRef := strings.TrimSpace(p.Entrypoint)
		if modelRef == "" {
			modelRef = ExtractAIModelIdentifier(p.Cmdline, nil)
		}
		if modelRef == "" {
			continue
		}
		key := p.AppName + "|" + modelRef
		if seen[key] {
			continue
		}
		seen[key] = true

		purl := fmt.Sprintf("pkg:generic/ml-model/%s", url.PathEscape(filepath.Base(modelRef)))
		eco := "ml-model"
		lowRef := strings.ToLower(modelRef)
		isWeightFile := strings.HasSuffix(lowRef, ".gguf") || strings.HasSuffix(lowRef, ".safetensors") ||
			strings.HasSuffix(lowRef, ".onnx") || strings.HasSuffix(lowRef, ".pt") ||
			strings.HasSuffix(lowRef, ".pth") || strings.HasSuffix(lowRef, ".pkl")
		if strings.Count(modelRef, "/") == 1 && !strings.HasPrefix(modelRef, "/") && !isWeightFile {
			// HuggingFace repo style: org/model-name (e.g. meta-llama/Llama-3.1-8B-Instruct)
			org, repo, _ := strings.Cut(modelRef, "/")
			if org != "" && repo != "" {
				purl = fmt.Sprintf("pkg:huggingface/%s/%s", url.PathEscape(org), url.PathEscape(repo))
				eco = "huggingface"
			}
		}
		props := []model.CycloneDXProperty{
			{Name: "karon:ecosystem", Value: eco},
			{Name: "karon:source_dir", Value: firstStr(p.ServedDir, p.Cwd)},
			{Name: "karon:scanner", Value: "karon-ml-bom"},
			{Name: "karon:loaded_in_memory", Value: "true"},
		}
		if p.AppName != "" {
			props = append(props, model.CycloneDXProperty{Name: "karon:app", Value: p.AppName})
		}
		comps = append(comps, model.CycloneDXComponent{
			Type:       "machine-learning-model",
			Name:       modelRef,
			Version:    firstStr(p.RuntimeVersion, "live"),
			PURL:       purl,
			Properties: props,
		})
	}
	return comps
}

func isAIRuntime(rt string) bool {
	switch strings.ToLower(strings.TrimSpace(rt)) {
	case "ollama", "vllm", "triton", "tgi", "llama-cpp", "litellm", "qdrant", "milvus", "weaviate", "chromadb":
		return true
	default:
		return false
	}
}

// DetectUnsafePickleArtifacts checks whether an AI/ML workload references unsafe Python pickle
// weight files (.pkl, .pt, .pth) instead of safe formats (.safetensors, .gguf).
func DetectUnsafePickleArtifacts(p model.ProcessInfo) []string {
	var hits []string
	check := func(s string) {
		low := strings.ToLower(s)
		for _, ext := range []string{".pkl", ".pickle", ".pt", ".pth"} {
			if strings.Contains(low, ext) {
				hits = append(hits, ext)
			}
		}
	}
	check(p.Entrypoint)
	check(p.Cmdline)
	if p.ServedDir != "" && dirExists(p.ServedDir) && (isAIRuntime(p.Runtime) || p.Runtime == "python") {
		if entries, err := os.ReadDir(p.ServedDir); err == nil {
			for i, ent := range entries {
				if i >= 100 || ent.IsDir() {
					continue
				}
				low := strings.ToLower(ent.Name())
				if strings.HasSuffix(low, ".pkl") || strings.HasSuffix(low, ".pt") || strings.HasSuffix(low, ".pth") {
					hits = append(hits, ent.Name())
					break
				}
			}
		}
	}
	return hits
}
