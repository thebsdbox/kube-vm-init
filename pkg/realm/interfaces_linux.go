package realm

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"

	"github.com/vishvananda/netlink"
)

// InterfaceConfig describes how one guest link is configured at boot.
type InterfaceConfig struct {
	// Name selects the link when MAC is empty.
	Name string
	// MAC selects the link by hardware address when set.
	MAC string
	// Mode is "dhcp", "static" or "none" (link up only).
	Mode string
	// Addresses are CIDR prefixes assigned in static mode.
	Addresses []string
	// Gateway is the default route next hop in static mode.
	Gateway string
	// MTU is applied when nonzero.
	MTU int
}

// ConfigureInterfaces brings up loopback and applies each interface
// configuration. DHCP clients run in the background. Errors for individual
// interfaces are collected so one bad link does not block the others.
func ConfigureInterfaces(configs []InterfaceConfig) error {
	if lo, err := netlink.LinkByName("lo"); err == nil {
		if err := netlink.LinkSetUp(lo); err != nil {
			slog.Warn("could not bring up loopback", "error", err)
		}
	}
	var errs []error
	for _, cfg := range configs {
		if err := configureInterface(cfg); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func configureInterface(cfg InterfaceConfig) error {
	link, err := findLink(cfg.Name, cfg.MAC)
	if err != nil {
		return err
	}
	name := link.Attrs().Name
	if cfg.MTU > 0 {
		if err := netlink.LinkSetMTU(link, cfg.MTU); err != nil {
			return fmt.Errorf("%s: set mtu %d: %w", name, cfg.MTU, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("%s: link up: %w", name, err)
	}
	switch cfg.Mode {
	case "", "dhcp":
		slog.Info("Starting DHCP client", "interface", name)
		go func() {
			if err := DHCPClientOn(name); err != nil {
				slog.Error("DHCP client failed", "interface", name, "error", err)
			}
		}()
	case "static":
		for _, cidr := range cfg.Addresses {
			addr, err := netlink.ParseAddr(cidr)
			if err != nil {
				return fmt.Errorf("%s: address %q: %w", name, cidr, err)
			}
			if err := netlink.AddrAdd(link, addr); err != nil {
				return fmt.Errorf("%s: add address %s: %w", name, cidr, err)
			}
			slog.Info("Added static address", "interface", name, "address", cidr)
		}
		if cfg.Gateway != "" {
			gw := net.ParseIP(cfg.Gateway)
			if gw == nil {
				return fmt.Errorf("%s: invalid gateway %q", name, cfg.Gateway)
			}
			route := netlink.Route{LinkIndex: link.Attrs().Index, Scope: netlink.SCOPE_UNIVERSE, Gw: gw}
			if err := netlink.RouteAdd(&route); err != nil {
				return fmt.Errorf("%s: add default route via %s: %w", name, gw, err)
			}
			slog.Info("Added default route", "interface", name, "gateway", gw.String())
		}
	case "none":
		slog.Info("Interface up without addresses", "interface", name)
	default:
		return fmt.Errorf("%s: unsupported mode %q", name, cfg.Mode)
	}
	return nil
}

func findLink(name, mac string) (netlink.Link, error) {
	if mac != "" {
		links, err := netlink.LinkList()
		if err != nil {
			return nil, fmt.Errorf("list links: %w", err)
		}
		for _, link := range links {
			if strings.EqualFold(link.Attrs().HardwareAddr.String(), mac) {
				return link, nil
			}
		}
		if name == "" {
			return nil, fmt.Errorf("no interface with mac %s", mac)
		}
		slog.Warn("no interface matched mac, falling back to name", "mac", mac, "interface", name)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("find interface %s: %w", name, err)
	}
	return link, nil
}
