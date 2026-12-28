package image

import "runtime"

// defaultPlatform is the Linux image for this machine's processor.
func defaultPlatform() string { return "linux/" + runtime.GOARCH }
