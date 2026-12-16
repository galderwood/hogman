package penlock

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/portshare"
)

// SAS holds an out-of-band Short Authentication String fingerprint rendered as
// both a 6-digit numeric code ("123-456") and 4 unambiguous English words.
type SAS struct {
	Numeric string
	Words   [4]string
	Digest  [HashSize]byte
}

// WordsString formats the 4-word SAS as hyphen-separated lowercase words.
func (s SAS) WordsString() string {
	return strings.Join(s.Words[:], "-")
}

// String renders both representations for native confirmation prompts.
func (s SAS) String() string {
	return s.Numeric + " (" + s.WordsString() + ")"
}

// ComputeDeviceSAS computes the domain-separated SAS fingerprint over
// canonical length-prefixed (pen_zone, tka_state_id, node_pubkey, kind).
func ComputeDeviceSAS(penZone string, tkaStateID [StateIDSize]byte, nodePubKey [PubKeySize]byte, kind string) (SAS, error) {
	if err := ValidatePenZone(penZone); err != nil {
		return SAS{}, err
	}
	if !isValidKind(kind) {
		return SAS{}, fmt.Errorf("%w: kind must be %q or %q", ErrInvalidSchema, KindPersonal, KindServer)
	}
	return computeSAS(penZone, tkaStateID, nodePubKey, kind, ""), nil
}

// ComputeSiteSAS computes the domain-separated SAS fingerprint over
// canonical length-prefixed (pen_zone, tka_state_id, node_pubkey, "server", fqdn)
// for headless server Share confirmation prompts.
func ComputeSiteSAS(penZone string, tkaStateID [StateIDSize]byte, nodePubKey [PubKeySize]byte, fqdn string) (SAS, error) {
	if err := ValidateSiteFQDNForOwner(fqdn, penZone); err != nil {
		return SAS{}, err
	}
	return computeSAS(penZone, tkaStateID, nodePubKey, KindServer, fqdn), nil
}

// ComputePortShareSAS computes the domain-separated SAS fingerprint over
// canonical length-prefixed (pen_zone, tka_state_id, node_pubkey, "server",
// tag=2, canonical_scope(subpen_slug), name, proto, big_endian_ports) for
// out-of-band Owner verification of game server TCP/UDP port shares.
func ComputePortShareSAS(
	penZone string,
	tkaStateID [StateIDSize]byte,
	nodePubKey [PubKeySize]byte,
	subPenSlug, name, proto string,
	ports []uint16,
) (SAS, error) {
	if err := ValidatePenZone(penZone); err != nil {
		return SAS{}, err
	}
	if err := ValidatePortShareNameForOwner(subPenSlug, name); err != nil {
		return SAS{}, err
	}
	if err := ValidatePortShareProto(proto); err != nil {
		return SAS{}, err
	}
	if err := ValidatePortSharePorts(ports); err != nil {
		return SAS{}, err
	}

	scope := portshare.CanonicalScope(subPenSlug)
	portBytes := make([]byte, 2*len(ports))
	for i, p := range ports {
		binary.BigEndian.PutUint16(portBytes[2*i:2*i+2], p)
	}

	buf := make([]byte, 0, len(DomainSAS)+len(penZone)+StateIDSize+PubKeySize+len(KindServer)+len(scope)+len(name)+len(proto)+len(portBytes)+48)
	buf = append(buf, DomainSAS...)
	buf = appendLengthPrefixed(buf, []byte(penZone))
	buf = appendLengthPrefixed(buf, tkaStateID[:])
	buf = appendLengthPrefixed(buf, nodePubKey[:])
	buf = appendLengthPrefixed(buf, []byte(KindServer))
	buf = append(buf, 2)
	buf = appendLengthPrefixed(buf, []byte(scope))
	buf = appendLengthPrefixed(buf, []byte(name))
	buf = appendLengthPrefixed(buf, []byte(proto))
	buf = appendLengthPrefixed(buf, portBytes)

	return sasFromDigest(sha256.Sum256(buf)), nil
}

func computeSAS(penZone string, tkaStateID [StateIDSize]byte, nodePubKey [PubKeySize]byte, kind, fqdn string) SAS {
	buf := make([]byte, 0, len(DomainSAS)+len(penZone)+StateIDSize+PubKeySize+len(kind)+len(fqdn)+32)
	buf = append(buf, DomainSAS...)
	buf = appendLengthPrefixed(buf, []byte(penZone))
	buf = appendLengthPrefixed(buf, tkaStateID[:])
	buf = appendLengthPrefixed(buf, nodePubKey[:])
	buf = appendLengthPrefixed(buf, []byte(kind))
	if fqdn == "" {
		buf = append(buf, 0)
	} else {
		buf = append(buf, 1)
		buf = appendLengthPrefixed(buf, []byte(fqdn))
	}

	return sasFromDigest(sha256.Sum256(buf))
}

func sasFromDigest(digest [HashSize]byte) SAS {
	num := binary.BigEndian.Uint64(digest[0:8]) % 1_000_000
	return SAS{
		Numeric: fmt.Sprintf("%03d-%03d", num/1000, num%1000),
		Words: [4]string{
			sasWordlist[digest[8]],
			sasWordlist[digest[9]],
			sasWordlist[digest[10]],
			sasWordlist[digest[11]],
		},
		Digest: digest,
	}
}

func appendLengthPrefixed(dst, item []byte) []byte {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(item)))
	dst = append(dst, lenBuf[:]...)
	return append(dst, item...)
}

// sasWordlist is a curated 256-word unambiguous English wordlist (3-8 lowercase
// ASCII letters, distinct phonetically and visually for voice/screen comparison).
var sasWordlist = [256]string{
	"acorn", "agate", "alder", "amber", "anchor", "anise", "anvil", "apple",
	"apron", "arbor", "arrow", "aspen", "atlas", "attic", "avocado", "badge",
	"bagel", "balsa", "bamboo", "banjo", "barge", "basil", "basin", "basket",
	"beacon", "beaver", "beech", "berry", "bison", "blade", "blanket", "bluff",
	"bobcat", "bonsai", "boulder", "branch", "brass", "breeze", "brick", "bridge",
	"brook", "brush", "bucket", "burrow", "bugle", "cabin", "cable", "cactus",
	"cairn", "camel", "canal", "candle", "canoe", "canyon", "caper", "carbon",
	"cargo", "carob", "carpet", "carrot", "castle", "cedar", "celery", "chalk",
	"charm", "cherry", "chest", "chime", "cider", "cinder", "citrus", "clasp",
	"cliff", "cloak", "clock", "cloud", "clover", "cobalt", "cobra", "cocoa",
	"comet", "compass", "condor", "copper", "coral", "cornet", "cotton", "cougar",
	"cradle", "crane", "crate", "creek", "crest", "cricket", "crocus", "crown",
	"crystal", "cumin", "cupola", "cypress", "dagger", "dahlia", "daisy", "delta",
	"denim", "desert", "diadem", "dinghy", "dolmen", "dolphin", "domino", "donkey",
	"dragon", "drum", "dunes", "eagle", "ebony", "echo", "egret", "elder",
	"elm", "ember", "emerald", "ermine", "falcon", "fennel", "fern", "ferry",
	"fiddle", "field", "fig", "finch", "fjord", "flannel", "flint", "flute",
	"forest", "forge", "fossil", "fox", "fresco", "frost", "funnel", "gable",
	"galaxy", "galley", "garden", "garnet", "gazelle", "gecko", "geyser", "ginger",
	"glacier", "glade", "globe", "gopher", "granite", "grape", "gravel", "griffin",
	"grove", "gull", "hammock", "harbor", "harp", "hawk", "hazel", "heather",
	"helmet", "hemlock", "heron", "hickory", "hill", "hollow", "honey", "hornet",
	"husky", "ibex", "icicle", "iguana", "indigo", "inlet", "iris", "iron",
	"island", "ivory", "ivy", "jackal", "jade", "jaguar", "jasper", "juniper",
	"kayak", "kelp", "kestrel", "kettle", "kiln", "kiwi", "koala", "lagoon",
	"lantern", "larch", "lark", "laurel", "lava", "lemon", "lemur", "lentil",
	"leopard", "lichen", "lilac", "linden", "linnet", "lizard", "llama", "locket",
	"locust", "lotus", "lumber", "lynx", "magpie", "mahogany", "mallow", "mango",
	"mantle", "maple", "marble", "marlin", "marmot", "marsh", "marten", "meadow",
	"melon", "mercury", "mesa", "meteor", "mica", "millet", "minnow", "mint",
	"mirror", "mitten", "monarch", "monsoon", "moose", "mortar", "moss", "moth",
	"muffin", "mullet", "mussel", "mustard", "myrtle", "narwhal", "nectar", "nettle",
}
