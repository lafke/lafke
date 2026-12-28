package advisory

// Allow reads a held source as if its terms permitted it, until the returned function
// is called. It keeps the reader of such a source tested while it is off.
func Allow(source string) func() {
	old := sources[source]
	sources[source] = Source{Use: Allowed}
	return func() { sources[source] = old }
}
