package life

// The checker parses this fixture function without calling it.
//
//goland:noinspection GoUnusedFunction
func helper() { go func() {}() }
