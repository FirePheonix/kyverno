package explain

var websiteUrl = ``

var description = []string{
	`Explains a CEL policy decision for a given resource.`,
	`Loads a ValidatingPolicy and a resource YAML offline (no cluster required),`,
	`evaluates the policy with trace mode on, and prints a per-expression breakdown`,
	`of scope, match conditions, variable resolutions, and verdict.`,
}

var examples = [][]string{
	{
		"# Explain a policy decision (table output)",
		"kyverno explain --policy require-labels.yaml --resource pod.yaml",
	},
	{
		"# JSON output",
		"kyverno explain --policy require-labels.yaml --resource pod.yaml --output json",
	},
	{
		"# YAML output",
		"kyverno explain --policy require-labels.yaml --resource pod.yaml --output yaml",
	},
}
