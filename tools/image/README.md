# The image of the node

`container/` holds what people use: the `Dockerfile`, `compose.yaml`, and the files for Kubernetes, with a pod that takes a wallet out of a cluster. [The guide](https://github.com/bitcoin-2050/docs/blob/main/guide/node/docker.md) says how to run them. These scripts make the image, and try it.

The programs are those of a release, as GitHub built and signed them. Nothing is compiled, and no command runs while the image is built. The system under them is Debian without a shell nor a package manager, at one digest. The programs need its C library and `libgcc_s`, and nothing else of it but the files that the C library reads to find names on the network.

## Make one yourself

You need Docker with Buildx, and Python 3.9 or later. This alone makes the image of the version that the `Dockerfile` names:

```sh
docker build --tag my-node container
```

This makes that of any release. It also checks the signature of its programs first, with the command-line tool of GitHub, and gives the same image, to the byte, whoever makes it and whenever:

```sh
python3 tools/image/build_image.py v1.0.0 --load my-node
```

It ends with the digest of the image, the one that the registry has for this kind of machine.

## Try it

```sh
python3 tools/image/try_image.py my-node --tag v1.0.0
python3 tools/image/try_image.py my-node --tag v1.0.0 --platform linux/amd64
```

It takes some ten seconds. The node starts, mines, stops and goes on from there, on a chain of its own. It is also asked for what it must refuse: to write outside of its volume, to answer a stranger, to take another archive than that of the release. `--tag` is the release that the image must be: its programs are compared with those of this release, whatever the `Dockerfile` names. Without it, the label of the image says which one. `--platform` is for the image of another kind of machine, which Docker then emulates.

With a cluster made for this, which has the image, that of `wallet-copy.yaml`, and a volume to give:

```sh
python3 tools/image/try_kubernetes.py --kubeconfig trial.kubeconfig
```

## Publish one

`.github/workflows/image.yml` starts by itself once a release is published. It tries the image on a machine of each kind, builds it again for both, checks that it is the one that was tried, and pushes it without a name. GitHub signs where it comes from and what it holds, and then it takes its names: `1.0.0`, and each of `1.0`, `1` and `latest` if no higher version is published that it covers. So a 1.0.5 that comes after a 1.1.0 takes `1.0`, and leaves `1` and `latest` where they are. Last, the same image, with the same digest and the same names, is copied to [Docker Hub](https://hub.docker.com/r/bitcoin2050/bitcoin-node).

- **A release that exists.** In the tab Actions, `image`, "Run workflow", and the tag. The same with the command line: `gh workflow run image.yml --repo bitcoin-2050/node --field tag=v1.0.0`.
- **The first time**, GitHub keeps the image private. Its owner opens it to everyone on the page of the package, under "Package settings".
- **The copy** needs a key of Docker Hub, which may read and write, in the secret `DOCKERHUB_TOKEN` of the repository. If this job alone fails, start it again alone, "Re-run failed jobs": it gives the names that are missing. GitHub allows it for thirty days.
- **Later, or if the names were given in part**, the same step works from any computer that is logged in to both registries: `python3 tools/image/build_image.py v1.0.0 --name ghcr.io/bitcoin-2050/bitcoin-node@<digest> --at docker.io/bitcoin2050/bitcoin-node`. Without `--at`, it finishes the names in the registry of GitHub.

A version that is published is refused: what it names never changes. A registry does not say whether a repository is missing or private, so its refusal to answer is never taken for a no. The image goes there first without a name, which replaces nothing. The registry then knows the repository, and only its clear "not found" lets the version take its name.

After a new version, its programs exist, and so do their sums: change the one that `container/Dockerfile`, `container/compose.yaml` and `container/kubernetes/node/kustomization.yaml` name, with the two sums of the `Dockerfile`. A test sees when they differ. The image of the new version does not wait for it: the workflow takes the version and the sums from the release, never from these files.

| Script | For |
| --- | --- |
| `build_image.py` | build, push, and give the names |
| `inventory.py` | list the packages and the libraries that an image holds, in the SPDX form |
| `try_image.py` | use an image as someone who pulls it would |
| `try_kubernetes.py` | use the files for Kubernetes in a cluster |

## Tests

```sh
python3 -B -m unittest discover -s tools/image
```
