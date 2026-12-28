package artifact_test

import "github.com/lafke/lafke/internal/host/advisory"

func noData(string) (advisory.Dataset, error) { return advisory.Dataset{}, advisory.ErrMissing }
