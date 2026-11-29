package models

// HFModelRepoURL is the public Hugging Face repository hosting all 4 Round 3 GGUF weights and Modelfiles.
const HFModelRepoURL = "https://huggingface.co/barbarosydev/nightwatch-r3-gguf"

// InstallerScriptURL is the canonical Nightwatch installer script.
const InstallerScriptURL = "https://raw.githubusercontent.com/barbarosydev/nightwatch-agent/main/install.sh"

// SpecialistTier describes one published Nightwatch Round 3 specialist model.
type SpecialistTier struct {
	Tier         string `json:"tier"`
	Tag          string `json:"tag"`
	AltTag       string `json:"alt_tag"`
	BaseModel    string `json:"base_model"`
	Quant        string `json:"quant"`
	SizeLabel    string `json:"size"`
	MinRAMGB     int    `json:"min_ram_gb"`
	HeldOutScore string `json:"held_out_tool_args"`
	MedianMS     int    `json:"median_ms"`
	GGUFFile     string `json:"gguf_file"`
	Modelfile    string `json:"modelfile"`
	SHA256       string `json:"sha256"`
}

// PublishedTiers lists the 4 Round 3 specialists hosted on Hugging Face (highest accuracy first).
var PublishedTiers = []SpecialistTier{
	{
		Tier:         "default",
		Tag:          "nightwatch-gemma4-e2b",
		AltTag:       "nightwatch-gemma4-e2b-r3-q5",
		BaseModel:    "google/gemma-4-E2B-it",
		Quant:        "Q5_K_M",
		SizeLabel:    "3.46 GB",
		MinRAMGB:     12,
		HeldOutScore: "97.5%",
		MedianMS:     203,
		GGUFFile:     "nightwatch-gemma4-e2b-r3-q5-q5_k_m.gguf",
		Modelfile:    "nightwatch-gemma4-e2b.Modelfile",
		SHA256:       "05670e7a731e31f6262b6fa2a553ff23107d9584c503454a3162e1c98ea85e66",
	},
	{
		Tier:         "balanced",
		Tag:          "nightwatch-qwen35-2b",
		AltTag:       "nightwatch-qwen35-2b-r3-q5",
		BaseModel:    "Qwen/Qwen3.5-2B",
		Quant:        "Q5_K_M",
		SizeLabel:    "1.35 GB",
		MinRAMGB:     6,
		HeldOutScore: "95.0%",
		MedianMS:     332,
		GGUFFile:     "nightwatch-qwen35-2b-r3-q5-q5_k_m.gguf",
		Modelfile:    "nightwatch-qwen35-2b.Modelfile",
		SHA256:       "2b3125737d0390418acc5da8b037dd05e5f248e27fe867ad9fdf620ae68b0750",
	},
	{
		Tier:         "small",
		Tag:          "nightwatch-qwen35-0.8b",
		AltTag:       "nightwatch-qwen35-0.8b-r3-q8",
		BaseModel:    "Qwen/Qwen3.5-0.8B",
		Quant:        "Q8_0",
		SizeLabel:    "774 MB",
		MinRAMGB:     4,
		HeldOutScore: "92.5%",
		MedianMS:     208,
		GGUFFile:     "nightwatch-qwen35-0.8b-r3-q8-q8_0.gguf",
		Modelfile:    "nightwatch-qwen35-0.8b.Modelfile",
		SHA256:       "189ebd0832b61bc5001524fa8c0e1595cd726fea4138b5e6ca2ee3b54f9ae9bb",
	},
	{
		Tier:         "tiny",
		Tag:          "nightwatch-qwen3-0.6b",
		AltTag:       "nightwatch-qwen3-0.6b-r3-q8",
		BaseModel:    "Qwen/Qwen3-0.6B",
		Quant:        "Q8_0",
		SizeLabel:    "610 MB",
		MinRAMGB:     0,
		HeldOutScore: "90.0%",
		MedianMS:     104,
		GGUFFile:     "nightwatch-qwen3-0.6b-r3-q8-q8_0.gguf",
		Modelfile:    "nightwatch-qwen3-0.6b.Modelfile",
		SHA256:       "b8d3fb3ef510cd67d8d79df482c9f29bce2f67bb51f32aef330460ae8504667d",
	},
}

// TierForTag returns the published tier matching an Ollama tag or tier name, if any.
func TierForTag(name string) (SpecialistTier, bool) {
	for _, t := range PublishedTiers {
		if name == t.Tier || name == t.Tag || name == t.Tag+":latest" || name == t.AltTag || name == t.AltTag+":latest" {
			return t, true
		}
	}
	return SpecialistTier{}, false
}
