// Command release-sig signs and verifies galderwood/hogman client release
// manifests (hogman-SHA256SUMS and /join/dl/SHA256SUMS) using the exact same
// dual Ed25519 + FIPS 204 ML-DSA-87 verifier and pinned public keyrings
// compiled into `hogman update`.
package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/galderwood/hogman/core/join/internal/releasesig"
)

const (
	maxKeyFileBytes  = 256 << 10
	maxManifestBytes = 64 << 10
	maxSigFileBytes  = 16 << 10
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "release-sig: %v\n", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	if len(args) < 1 {
		return errors.New("usage: release-sig <keygen|sign|verify> [flags]")
	}
	switch args[0] {
	case "keygen":
		return cmdKeygen(args[1:], stdout, stderr)
	case "sign":
		return cmdSign(args[1:], stderr)
	case "verify":
		return cmdVerify(args[1:], stdout, stderr)
	default:
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func readBounded(path string, maxBytes int64) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte limit (%d bytes)", path, maxBytes, fi.Size())
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%s exceeds %d-byte limit", path, maxBytes)
	}
	return data, nil
}

func writeExclusive(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(path)
		return werr
	}
	if cerr != nil {
		_ = os.Remove(path)
		return cerr
	}
	return nil
}

func cmdKeygen(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	outDir := fs.String("out-dir", "", "directory to write new Ed25519 + ML-DSA-87 keypairs (refuses to overwrite)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *outDir == "" {
		return errors.New("keygen requires --out-dir <dir>")
	}
	if err := os.MkdirAll(*outDir, 0o700); err != nil {
		return err
	}

	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Ed25519 key: %w", err)
	}
	edPrivDER, err := x509.MarshalPKCS8PrivateKey(edPriv)
	if err != nil {
		return fmt.Errorf("marshal Ed25519 private key: %w", err)
	}
	edPubDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		return fmt.Errorf("marshal Ed25519 public key: %w", err)
	}

	pqPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return fmt.Errorf("generate ML-DSA-87 key: %w", err)
	}

	edPrivPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: edPrivDER})
	edPubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edPubDER})
	pqSeedPEM := pem.EncodeToMemory(&pem.Block{Type: releasesig.PEMTypeMLDSA87Seed, Bytes: pqPriv.Bytes()})
	pqPubPEM := pem.EncodeToMemory(&pem.Block{Type: releasesig.PEMTypeMLDSA87Pub, Bytes: pqPriv.PublicKey().Bytes()})

	if err := writeExclusive(filepath.Join(*outDir, "ed25519.key.pem"), edPrivPEM, 0o600); err != nil {
		return err
	}
	if err := writeExclusive(filepath.Join(*outDir, "ed25519.pub.pem"), edPubPEM, 0o644); err != nil {
		return err
	}
	if err := writeExclusive(filepath.Join(*outDir, "mldsa87.seed.pem"), pqSeedPEM, 0o600); err != nil {
		return err
	}
	if err := writeExclusive(filepath.Join(*outDir, "mldsa87.pub.pem"), pqPubPEM, 0o644); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "generated Ed25519 + ML-DSA-87 keypairs in %s\n", *outDir)
	return err
}

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".release-sig-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	keep := false
	defer func() {
		_ = tmp.Close()
		if !keep {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	keep = true
	return nil
}

func cmdSign(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	edKeyFile := fs.String("ed25519-key", "", "Ed25519 PKCS#8 private key PEM file")
	pqKeyFile := fs.String("mldsa87-key", "", "ML-DSA-87 private seed PEM file")
	inFile := fs.String("in", "", "manifest file to sign (e.g. hogman-SHA256SUMS)")
	outPrefix := fs.String("out-prefix", "", "output prefix (writes <prefix>.sig and <prefix>.mldsa87.sig; defaults to --in)")
	ctxStr := fs.String("context", releasesig.ReleaseSigContext, "FIPS 204 ML-DSA-87 domain-separation context")
	stampVersion := fs.String("version", "", "canonical release version to stamp into manifest headers before signing")
	stampSerial := fs.Uint64("serial", 0, "positive monotonic release serial to stamp into manifest headers before signing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *edKeyFile == "" || *pqKeyFile == "" || *inFile == "" {
		return errors.New("sign requires --ed25519-key, --mldsa87-key, and --in")
	}
	if (*stampVersion != "") != (*stampSerial != 0) {
		return errors.New("sign requires both --version and --serial when stamping manifest metadata")
	}
	prefix := *outPrefix
	if prefix == "" {
		prefix = *inFile
	}

	edKeyBytes, err := readBounded(*edKeyFile, maxKeyFileBytes)
	if err != nil {
		return err
	}
	edPriv, err := releasesig.ParseEd25519PrivateKeyPEM(edKeyBytes)
	if err != nil {
		return err
	}
	pqKeyBytes, err := readBounded(*pqKeyFile, maxKeyFileBytes)
	if err != nil {
		return err
	}
	pqPriv, err := releasesig.ParseMLDSA87SeedPEM(pqKeyBytes)
	if err != nil {
		return err
	}
	manifest, err := readBounded(*inFile, maxManifestBytes)
	if err != nil {
		return err
	}
	if *stampVersion != "" {
		if existing, perr := releasesig.ParseManifestMetadata(manifest); perr == nil {
			if existing.Version != *stampVersion || existing.Serial != *stampSerial {
				return fmt.Errorf("manifest metadata (%s, serial %d) does not match requested (%s, serial %d)",
					existing.Version, existing.Serial, *stampVersion, *stampSerial)
			}
		} else {
			stamped, serr := releasesig.StampManifestMetadata(manifest, *stampVersion, *stampSerial)
			if serr != nil {
				return serr
			}
			if int64(len(stamped)) > maxManifestBytes {
				return fmt.Errorf("%s exceeds %d-byte limit after stamping headers", *inFile, maxManifestBytes)
			}
			if werr := writeAtomic(*inFile, stamped, 0o644); werr != nil {
				return werr
			}
			manifest = stamped
		}
	}
	if _, err := releasesig.ParseManifestMetadata(manifest); err != nil {
		return fmt.Errorf("refusing to sign manifest without valid release metadata: %w", err)
	}

	edSig, pqEnv, err := releasesig.SignDualManifest(manifest, edPriv, pqPriv, *ctxStr)
	if err != nil {
		return err
	}
	if err := os.WriteFile(prefix+".sig", edSig, 0o644); err != nil {
		return err
	}
	return os.WriteFile(prefix+".mldsa87.sig", pqEnv, 0o644)
}

func cmdVerify(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inFile := fs.String("in", "", "manifest file to verify")
	edSigFile := fs.String("ed-sig", "", "Ed25519 raw signature file (defaults to <in>.sig)")
	pqSigFile := fs.String("mldsa87-sig", "", "ML-DSA-87 signature envelope file (defaults to <in>.mldsa87.sig)")
	edPubFile := fs.String("ed-pubkeys", "", "optional Ed25519 public keyring PEM override (defaults to compiled-in pinned keys)")
	pqPubFile := fs.String("mldsa87-pubkeys", "", "optional ML-DSA-87 public keyring PEM override (defaults to compiled-in pinned keys)")
	ctxStr := fs.String("context", releasesig.ReleaseSigContext, "FIPS 204 ML-DSA-87 domain-separation context")
	expectVersion := fs.String("expect-version", "", "optional expected signed # hogman-release-version value")
	minSerial := fs.Uint64("min-serial", 0, "optional minimum signed # hogman-release-serial value")
	printMeta := fs.Bool("print-metadata", false, "print verified version=<v> and serial=<s> lines to stdout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *inFile == "" {
		return errors.New("verify requires --in <manifest>")
	}
	edPath := *edSigFile
	if edPath == "" {
		edPath = *inFile + ".sig"
	}
	pqPath := *pqSigFile
	if pqPath == "" {
		pqPath = *inFile + ".mldsa87.sig"
	}

	var (
		edKeys []ed25519.PublicKey
		pqKeys []*mldsa.PublicKey
		err    error
	)
	if *edPubFile == "" && *pqPubFile == "" {
		edKeys, pqKeys, err = releasesig.PinnedReleaseKeyrings()
		if err != nil {
			return err
		}
	} else {
		if *edPubFile == "" || *pqPubFile == "" {
			return errors.New("--ed-pubkeys and --mldsa87-pubkeys must both be set when overriding pinned keys")
		}
		edPEM, rerr := readBounded(*edPubFile, maxKeyFileBytes)
		if rerr != nil {
			return rerr
		}
		pqPEM, rerr := readBounded(*pqPubFile, maxKeyFileBytes)
		if rerr != nil {
			return rerr
		}
		edKeys, err = releasesig.ParseEd25519PubKeysPEM(edPEM)
		if err != nil {
			return err
		}
		pqKeys, err = releasesig.ParseMLDSA87PubKeysPEM(pqPEM)
		if err != nil {
			return err
		}
	}

	manifest, err := readBounded(*inFile, maxManifestBytes)
	if err != nil {
		return err
	}
	edSig, err := readBounded(edPath, ed25519.SignatureSize)
	if err != nil {
		return err
	}
	pqEnv, err := readBounded(pqPath, maxSigFileBytes)
	if err != nil {
		return err
	}
	if err := releasesig.VerifyDualManifestSignature(manifest, edSig, pqEnv, edKeys, pqKeys, *ctxStr); err != nil {
		return err
	}
	meta, err := releasesig.ParseManifestMetadata(manifest)
	if err != nil {
		return err
	}
	if *expectVersion != "" && meta.Version != *expectVersion {
		return fmt.Errorf("signed manifest version %q != expected %q", meta.Version, *expectVersion)
	}
	if *minSerial > 0 && meta.Serial < *minSerial {
		return fmt.Errorf("signed manifest serial %d < minimum %d", meta.Serial, *minSerial)
	}
	if *printMeta {
		if _, err := fmt.Fprintf(stdout, "version=%s\nserial=%d\n", meta.Version, meta.Serial); err != nil {
			return err
		}
	}
	return nil
}
