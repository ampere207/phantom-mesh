package utils

import (
	"context"
	"fmt"
	"io"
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

// RunContainer pulls (if needed) and starts a container for a deceptive service.
// Returns the container ID on success.
func (d *DockerClient) RunContainer(ctx context.Context, spec *honeypots.DeploymentSpec) (string, error) {
	// Pull image if not present.
	if err := d.pullImage(ctx, spec.ImageName); err != nil {
		return "", fmt.Errorf("pulling image %q: %w", spec.ImageName, err)
	}

	// Build port bindings.
	portBindings := nat.PortMap{}
	exposedPorts := nat.PortSet{}

	internalPort := nat.Port(fmt.Sprintf("%d/tcp", spec.InternalPort))
	exposedPorts[internalPort] = struct{}{}
	portBindings[internalPort] = []nat.PortBinding{
		{
			HostIP:   "0.0.0.0",
			HostPort: fmt.Sprintf("%d", spec.ExternalPort),
		},
	}

	// Container configuration.
	containerCfg := &container.Config{
		Image:        spec.ImageName,
		Env:          spec.Env,
		Labels:       spec.Labels,
		ExposedPorts: exposedPorts,
	}

	// Host configuration.
	hostCfg := &container.HostConfig{
		PortBindings: portBindings,
		RestartPolicy: container.RestartPolicy{
			Name: container.RestartPolicyMode(spec.RestartPolicy),
		},
		// Resource limits to contain potential abuse.
		Resources: container.Resources{
			Memory:   512 * 1024 * 1024, // 512 MB
			NanoCPUs: 500_000_000,        // 0.5 CPU
		},
	}

	// Network configuration.
	networkCfg := &network.NetworkingConfig{}
	if spec.Network != "" {
		networkCfg.EndpointsConfig = map[string]*network.EndpointSettings{
			spec.Network: {},
		}
	}

	resp, err := d.client.ContainerCreate(ctx, containerCfg, hostCfg, networkCfg, nil, spec.ContainerName)
	if err != nil {
		return "", fmt.Errorf("creating container: %w", err)
	}

	if err := d.client.ContainerStart(ctx, resp.ID, container.StartOptions{}); err != nil {
		// Clean up the created but unstarted container.
		_ = d.client.ContainerRemove(ctx, resp.ID, container.RemoveOptions{Force: true})
		return "", fmt.Errorf("starting container: %w", err)
	}

	return resp.ID, nil
}

// StopContainer gracefully stops and removes a container.
func (d *DockerClient) StopContainer(ctx context.Context, containerID string) error {
	timeout := 10
	stopCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	if err := d.client.ContainerStop(stopCtx, containerID, container.StopOptions{Timeout: &timeout}); err != nil {
		return fmt.Errorf("stopping container %s: %w", containerID[:12], err)
	}

	if err := d.client.ContainerRemove(ctx, containerID, container.RemoveOptions{
		RemoveVolumes: true,
		Force:         true,
	}); err != nil {
		return fmt.Errorf("removing container %s: %w", containerID[:12], err)
	}
	return nil
}

// InspectContainer returns the current runtime state of a container.
func (d *DockerClient) InspectContainer(ctx context.Context, containerID string) (*honeypots.ContainerState, error) {
	info, err := d.client.ContainerInspect(ctx, containerID)
	if err != nil {
		return &honeypots.ContainerState{Status: models.HoneypotStatusError, Error: err.Error()}, nil
	}

	state := &honeypots.ContainerState{
		ContainerID: containerID,
	}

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
		t, _ := time.Parse(time.RFC3339Nano, info.State.StartedAt)
		state.StartedAt = &t
	}

	return state, nil
}

// ListManagedContainers returns all containers with the phantommesh.managed label.
func (d *DockerClient) ListManagedContainers(ctx context.Context) ([]types.Container, error) {
	return d.client.ContainerList(ctx, container.ListOptions{
		All: true,
		Filters: filters.NewArgs(
			filters.Arg("label", "phantommesh.managed=true"),
		),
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

// pullImage pulls a Docker image if not already cached locally.
func (d *DockerClient) pullImage(ctx context.Context, imageName string) error {
	// Check if image exists locally first.
	_, _, err := d.client.ImageInspectWithRaw(ctx, imageName)
	if err == nil {
		return nil // Already cached.
	}

	// Pull from registry.
	reader, err := d.client.ImagePull(ctx, imageName, image.PullOptions{})
	if err != nil {
		return err
	}
	defer reader.Close()
	// Drain the pull output — required or the pull won't complete.
	_, _ = io.Copy(io.Discard, reader)
	return nil
}
