package json

// Clone copies the mutable containers in a decoded JSON value.
func Clone(value any) any {
	switch item := value.(type) {
	case map[string]any:
		if item == nil {
			return item
		}
		result := make(map[string]any, len(item))
		for key, child := range item {
			result[key] = Clone(child)
		}
		return result
	case []any:
		if item == nil {
			return item
		}
		result := make([]any, len(item))
		for i, child := range item {
			result[i] = Clone(child)
		}
		return result
	case []map[string]any:
		if item == nil {
			return item
		}
		result := make([]map[string]any, len(item))
		for i, child := range item {
			result[i] = Clone(child).(map[string]any)
		}
		return result
	case []string:
		return append(item[:0:0], item...)
	default:
		return value
	}
}
