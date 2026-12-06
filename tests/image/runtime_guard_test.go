// Repo-side guard, not a design case: it pins the carrier image's client
// runtime. The frozen Agent CLI artifacts are musl-linked — omp 19.4.0 names
// /lib/ld-musl-x86_64.so.1 as its program interpreter and links
// libstdc++.so.6 plus libc.musl-x86_64.so.1 — and the carrier's base is
// Debian, whose glibc answers none of that. A carrier that drops this runtime
// still downloads the artifact and then fails at the dynamic loader, so the
// Job never reaches registration.
package image

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// carrierRecipe is the released image's recipe, relative to this package.
var carrierRecipe = filepath.Join("..", "..", "Dockerfile")

// carrierRuntimeLibraries are the files a musl-linked artifact loads, in the
// place the musl loader searches. The loader itself is listed first because
// the soname libstdc++ needs is a link to it.
var carrierRuntimeLibraries = []string{
	"/lib/ld-musl-x86_64.so.1",
	"/usr/lib/libstdc++.so.6",
	"/usr/lib/libgcc_s.so.1",
}

type buildStage struct {
	name     string
	packages map[string]bool
	copies   map[string]string // destination inside this stage -> --from stage
	symlinks map[string]string // link path made in this stage -> its target
	shipping bool
}

func TestCarrierImage__ShipsTheMuslRuntimeItsAgentCLIsLink(t *testing.T) {
	raw, err := os.ReadFile(carrierRecipe)
	if err != nil {
		t.Fatalf("read the carrier recipe: %v", err)
	}

	var stages []*buildStage
	var current *buildStage
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		switch fields[0] {
		case "FROM":
			current = &buildStage{packages: map[string]bool{}, copies: map[string]string{}, symlinks: map[string]string{}}
			for i, field := range fields[1:] {
				if strings.EqualFold(field, "AS") && i+2 < len(fields) {
					current.name = fields[i+2]
				}
			}
			if current.name == "" {
				current.shipping = true
			}
			stages = append(stages, current)
		case "COPY":
			// Args are mutually exclusive in this recipe: one of --from or a
			// plain source/destination pair.
			destination := fields[len(fields)-1]
			source := ""
			for _, field := range fields[1 : len(fields)-1] {
				if from, ok := strings.CutPrefix(field, "--from="); ok {
					source = from
				}
			}
			current.copies[destination] = source
		case "RUN":
			adding := false
			for _, field := range fields {
				switch {
				case field == "add":
					adding = true
				case adding && !strings.HasPrefix(field, "-"):
					current.packages[field] = true
				}
			}
			if target, link, ok := symlinkOperands(fields); ok {
				current.symlinks[link] = target
			}
		}
	}

	// The runtime comes from an Alpine stage: musl's own libstdc++ and
	// libgcc, not Debian's glibc pair under another name.
	muslStage := ""
	for _, stage := range stages {
		if stage.packages["libstdc++"] && stage.packages["libgcc"] {
			muslStage = stage.name
		}
	}
	if muslStage == "" {
		t.Fatalf("no image stage installs musl's libstdc++ and libgcc: a musl-linked agent CLI writes its bytes, then fails at the loader")
	}

	shipped := false
	for _, stage := range stages {
		if stage.shipping {
			shipped = true
		}
		for _, library := range carrierRuntimeLibraries {
			source, ok := stage.copies[library]
			if stage.shipping && (!ok || source != muslStage) {
				t.Fatalf("the carrier does not ship %s from stage %q: a musl-linked agent CLI cannot start without it", library, muslStage)
			}
		}
	}
	if !shipped {
		t.Fatal("the recipe has no shipping stage")
	}

	// libstdc++ names libc.musl-x86_64.so.1, and that soname is the loader
	// under another name. Only the shipping stage reaches the released image,
	// so a link made in an earlier stage would be built and then dropped.
	for _, stage := range stages {
		if !stage.shipping {
			continue
		}
		if target := stage.symlinks[muslLIBCSONAME]; target != muslLoader {
			t.Fatalf("the shipping stage links %s to %q, want %q: the musl libstdc++ cannot resolve its own libc", muslLIBCSONAME, target, muslLoader)
		}
	}
}

const (
	muslLIBCSONAME = "/lib/libc.musl-x86_64.so.1"
	muslLoader     = "/lib/ld-musl-x86_64.so.1"
)

// symlinkOperands returns the target and the link path of a `ln -s` command in
// one RUN instruction, in that order.
func symlinkOperands(fields []string) (target, link string, ok bool) {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] != "ln" || fields[i+1] != "-s" {
			continue
		}
		var operands []string
		for _, field := range fields[i+2:] {
			if !strings.HasPrefix(field, "-") {
				operands = append(operands, field)
			}
		}
		if len(operands) == 2 {
			return operands[0], operands[1], true
		}
	}
	return "", "", false
}
