package utils

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/docker/docker/api/types"
	"github.com/docker/docker/api/types/container"
	"github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/api/types/image"
	"github.com/docker/docker/api/types/network"
	dockerclient "github.com/docker/docker/client"
	"github.com/docker/go-connections/nat"

	"github.com/phantommesh/api/honeypots"
	"github.com/phantommesh/api/models"
)

// DockerClient wraps the Docker SDK client with PhantomMesh-specific operations.
type DockerClient struct {
	client *dockerclient.Client
}

// NewDockerClient initializes a Docker client from environment (DOCKER_HOST).
// In the compose deployment DOCKER_HOST points at a socket proxy that only
// exposes the container, image and network endpoints the API needs.
func NewDockerClient() (*DockerClient, error) {
	cli, err := dockerclient.NewClientWithOpts(
		dockerclient.FromEnv,
		dockerclient.WithAPIVersionNegotiation(),
	)
	if err != nil {
		return nil, fmt.Errorf("creating docker client: %w", err)
	}
	return &DockerClient{client: cli}, nil
}

// ShortID returns a printable prefix of a container ID or name without panicking on short input.
func ShortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

// IsPortConflict reports whether a Docker error means the host port is already taken.
func IsPortConflict(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "port is already allocated") ||
		strings.Contains(msg, "address already in use") ||
		strings.Contains(msg, "bind for")
}

// RunContainer pulls (if needed) and starts a container for a deceptive service.
// Returns the container ID on success.
func (d *DockerClient) RunContainer(ctx context.Context, spec *honeypots.DeploymentSpec) (string, error) {
	if err := d.ensureImage(ctx, spec.ImageName); err != nil {
		return "", err
	}

	internalPort := nat.Port(fmt.Sprintf("%d/tcp", spec.InternalPort))
	exposedPorts := nat.PortSet{internalPort: struct{}{}}
	portBindings := nat.PortMap{
		internalPort: []nat.PortBinding{{HostIP: "0.0.0.0", HostPort: fmt.Sprintf("%d", spec.ExternalPort)}},
	}

	containerCfg := &container.Config{
		Image:        spec.ImageName,
		Env:          spec.Env,
		Labels:       spec.Labels,
		ExposedPorts: exposedPorts,
	}

	limits := spec.Resources
	if limits.MemoryMB == 0 {
		limits.MemoryMB = 512
	}
	if limits.CPUs == 0 {
		limits.CPUs = 0.5
	}
	if limits.PIDs == 0 {
		limits.PIDs = 256
	}
	pids := limits.PIDs

	hostCfg := &container.HostConfig{
		PortBindings: portBindings,
		RestartPolicy: container.RestartPolicy{
			Name: container.RestartPolicyMode(spec.RestartPolicy),
		},
		// Resource limits contain a compromised or abused decoy.
		Resources: container.Resources{
			Memory:    limits.MemoryMB * 1024 * 1024,
			NanoCPUs:  int64(limits.CPUs * 1e9),
			PidsLimit: &pids,
		},
		// No setuid escalation inside the decoy.
		SecurityOpt: []string{"no-new-privileges:true"},
	}
	if limits.DropAllCaps {
		hostCfg.CapDrop = []string{"ALL"}
		hostCfg.ReadonlyRootfs = true
	}

	networkCfg := &network.NetworkingConfig{}
	if spec.Network != "" {
		networkCfg.EndpointsConfig = map[string]*network.EndpointSettings{spec.Network: {}}
	}

	resp, err := d.client.ContainerCreate(ctx, containerCfg, hostCfg, networkCfg, nil, spec.ContainerName)
	if err != nil {
		return "", fmt.Errorf("creating container: %w", err)
	}

	if err := d.client.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		// Clean up the created but unstarted container.
		_ = d.client.ContainerRemove(context.Background(), resp.ID, container.RemoveOptions{Force: true})
		return "", fmt.Errorf("starting container: %w", err)
	}

	return resp.ID, nil
}

// StopContainer stops a container and, when remove is true, deletes it.
func (d *DockerClient) StopContainer(ctx context.Context, ref string, remove bool) error {
	timeout := 10
	stopCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if err := d.client.ContainerStop(stopCtx, ref, container.StopOptions{Timeout: &timeout}); err != nil {
		if !dockerclient.IsErrNotFound(err) {
			return fmt.Errorf("stopping container %s: %w", ShortID(ref), err)
		}
	}
	if !remove {
		return nil
	}
	if err := d.client.ContainerRemove(ctx, ref, container.RemoveOptions{RemoveVolumes: true, Force: true}); err != nil {
		if dockerclient.IsErrNotFound(err) {
			return nil
		}
		return fmt.Errorf("removing container %s: %w", ShortID(ref), err)
	}
	return nil
}

// StartContainer starts an existing (stopped) container.
func (d *DockerClient) StartContainer(ctx context.Context, ref string) error {
	return d.client.ContainerStart(ctx, ref, container.StartOptions{})
}

// RestartContainer restarts an existing container in place.
func (d *DockerClient) RestartContainer(ctx context.Context, ref string) error {
	timeout := 10
	return d.client.ContainerRestart(ctx, ref, container.StopOptions{Timeout: &timeout})
}

// InspectContainer returns the current runtime state of a container.
func (d *DockerClient) InspectContainer(ctx context.Context, ref string) (*honeypots.ContainerState, error) {
	info, err := d.client.ContainerInspect(ctx, ref)
	if err != nil {
		return &honeypots.ContainerState{Status: models.HoneypotStatusError, Error: err.Error()}, nil
	}

	state := &honeypots.ContainerState{ContainerID: info.ID}

	switch info.State.Status {
	case "running":
		state.Status = models.HoneypotStatusActive
	case "created", "restarting":
		state.Status = models.HoneypotStatusDeploying
	case "exited", "dead", "removing":
		state.Status = models.HoneypotStatusStopped
		state.ExitCode = info.State.ExitCode
	default:
		state.Status = models.HoneypotStatusDegraded
	}

	if info.State.StartedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, info.State.StartedAt); err == nil {
			state.StartedAt = &t
		}
	}

	return state, nil
}

// ContainerID resolves a container name or ID to its full ID.
func (d *DockerClient) ContainerID(ctx context.Context, ref string) (string, error) {
	info, err := d.client.ContainerInspect(ctx, ref)
	if err != nil {
		return "", err
	}
	return info.ID, nil
}

// PublishedPorts returns every host port currently published by a running container.
func (d *DockerClient) PublishedPorts(ctx context.Context) (map[int]bool, error) {
	list, err := d.client.ContainerList(ctx, container.ListOptions{})
	if err != nil {
		return nil, err
	}
	used := map[int]bool{}
	for _, c := range list {
		for _, p := range c.Ports {
			if p.PublicPort != 0 {
				used[int(p.PublicPort)] = true
			}
		}
	}
	return used, nil
}

// RecreateWithEnv replaces a container with an identical one whose environment
// has the given overrides applied. Ports, limits, labels, restart policy and
// network attachments (including aliases) are copied from the original, so it
// works for containers started by compose as well as by the API.
// The original is kept (stopped and renamed) until the replacement is running,
// and is restored if anything fails. Returns the new container ID.
func (d *DockerClient) RecreateWithEnv(ctx context.Context, ref string, overrides map[string]string) (string, error) {
	info, err := d.client.ContainerInspect(ctx, ref)
	if err != nil {
		return "", fmt.Errorf("inspecting %s: %w", ref, err)
	}
	name := strings.TrimPrefix(info.Name, "/")
	oldID := info.ID

	cfg := info.Config
	cfg.Env = mergeEnv(cfg.Env, overrides)
	hostCfg := info.HostConfig

	// Networks: attach the first at create time, the rest afterwards.
	type netAttach struct {
		name     string
		settings *network.EndpointSettings
	}
	var nets []netAttach
	for netName, ep := range info.NetworkSettings.Networks {
		var aliases []string
		for _, a := range ep.Aliases {
			if !strings.HasPrefix(oldID, a) { // skip the old container's ID alias
				aliases = append(aliases, a)
			}
		}
		nets = append(nets, netAttach{netName, &network.EndpointSettings{Aliases: aliases}})
	}
	netCfg := &network.NetworkingConfig{}
	if len(nets) > 0 && !hostCfg.NetworkMode.IsHost() && !hostCfg.NetworkMode.IsNone() {
		netCfg.EndpointsConfig = map[string]*network.EndpointSettings{nets[0].name: nets[0].settings}
	}

	// Step aside: stop the original and move it out of the way.
	if err := d.StopContainer(ctx, oldID, false); err != nil {
		return "", err
	}
	backupName := fmt.Sprintf("%s-pm-old-%d", name, time.Now().Unix())
	if err := d.client.ContainerRename(ctx, oldID, backupName); err != nil {
		_ = d.client.ContainerStart(ctx, oldID, container.StartOptions{})
		return "", fmt.Errorf("renaming original container: %w", err)
	}

	restore := func(newID string) {
		bg := context.Background()
		if newID != "" {
			_ = d.client.ContainerRemove(bg, newID, container.RemoveOptions{Force: true})
		}
		_ = d.client.ContainerRename(bg, oldID, name)
		_ = d.client.ContainerStart(bg, oldID, container.StartOptions{})
	}

	resp, err := d.client.ContainerCreate(ctx, cfg, hostCfg, netCfg, nil, name)
	if err != nil {
		restore("")
		return "", fmt.Errorf("creating replacement container: %w", err)
	}
	for _, n := range nets[min(1, len(nets)):] {
		if hostCfg.NetworkMode.IsHost() || hostCfg.NetworkMode.IsNone() {
			break
		}
		if err := d.client.NetworkConnect(ctx, n.name, resp.ID, n.settings); err != nil {
			restore(resp.ID)
			return "", fmt.Errorf("connecting replacement to %s: %w", n.name, err)
		}
	}
	if err := d.client.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		restore(resp.ID)
		return "", fmt.Errorf("starting replacement container: %w", err)
	}

	_ = d.client.ContainerRemove(context.Background(), oldID, container.RemoveOptions{Force: true})
	return resp.ID, nil
}

// ListManagedContainers returns all containers with the phantommesh.managed label.
func (d *DockerClient) ListManagedContainers(ctx context.Context) ([]types.Container, error) {
	return d.client.ContainerList(ctx, container.ListOptions{
		All:     true,
		Filters: filters.NewArgs(filters.Arg("label", "phantommesh.managed=true")),
	})
}

// EnsureNetwork creates the PhantomMesh Docker network if it doesn't exist.
func (d *DockerClient) EnsureNetwork(ctx context.Context, networkName string) error {
	networks, err := d.client.NetworkList(ctx, network.ListOptions{
		Filters: filters.NewArgs(filters.Arg("name", networkName)),
	})
	if err != nil {
		return fmt.Errorf("listing networks: %w", err)
	}

	for _, n := range networks {
		if n.Name == networkName {
			return nil // Already exists.
		}
	}

	_, err = d.client.NetworkCreate(ctx, networkName, network.CreateOptions{
		Driver: "bridge",
		Labels: map[string]string{"phantommesh.managed": "true"},
	})
	return err
}

// ensureImage uses a local image when present and otherwise pulls it.
func (d *DockerClient) ensureImage(ctx context.Context, imageName string) error {
	if _, _, err := d.client.ImageInspectWithRaw(ctx, imageName); err == nil {
		return nil // Already cached.
	}

	reader, err := d.client.ImagePull(ctx, imageName, image.PullOptions{})
	if err != nil {
		if strings.HasPrefix(imageName, "phantommesh/") {
			return fmt.Errorf("image %q is not built locally — run `docker compose build` first: %w", imageName, err)
		}
		return fmt.Errorf("pulling image %q: %w", imageName, err)
	}
	defer reader.Close()
	// Drain the pull output — required or the pull won't complete.
	_, _ = io.Copy(io.Discard, reader)
	return nil
}

// mergeEnv applies KEY=value overrides to an environment list.
func mergeEnv(env []string, overrides map[string]string) []string {
	out := make([]string, 0, len(env)+len(overrides))
	seen := map[string]bool{}
	for _, kv := range env {
		key := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			key = kv[:i]
		}
		if v, ok := overrides[key]; ok {
			out = append(out, key+"="+v)
			seen[key] = true
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		if !seen[k] {
			out = append(out, k+"="+v)
		}
	}
	return out
}
