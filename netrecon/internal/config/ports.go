package config

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Port numbers accepted in a port list.
const (
	MinPort = 1
	MaxPort = 65535
)

// top100 is Nmap's list of the 100 most common TCP ports.
var top100 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113,
	119, 135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514,
	515, 543, 544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027,
	1028, 1029, 1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717,
	3000, 3128, 3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357,
	5432, 5631, 5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080,
	8081, 8443, 8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156,
	49157,
}

// ParsePorts parses a port list such as "22,80,443", "1-1024", "top100" or a
// comma-separated mix of them. The result is sorted and has no duplicates.
func ParsePorts(spec string) ([]int, error) {
	if strings.TrimSpace(spec) == "" {
		return nil, fmt.Errorf("port list is empty")
	}
	var ports []int
	for item := range strings.SplitSeq(spec, ",") {
		item = strings.TrimSpace(item)
		switch {
		case item == "":
			return nil, fmt.Errorf("port list %q has an empty entry", spec)
		case strings.EqualFold(item, "top100"):
			ports = append(ports, top100...)
		case strings.Contains(item, "-"):
			lo, hi, _ := strings.Cut(item, "-")
			start, err := parsePort(lo)
			if err != nil {
				return nil, fmt.Errorf("port range %q: %w", item, err)
			}
			end, err := parsePort(hi)
			if err != nil {
				return nil, fmt.Errorf("port range %q: %w", item, err)
			}
			if start > end {
				return nil, fmt.Errorf("port range %q: start is greater than end", item)
			}
			for p := start; p <= end; p++ {
				ports = append(ports, p)
			}
		default:
			p, err := parsePort(item)
			if err != nil {
				return nil, err
			}
			ports = append(ports, p)
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("%q is not a port number", s)
	}
	if p < MinPort || p > MaxPort {
		return 0, fmt.Errorf("port %d is outside %d-%d", p, MinPort, MaxPort)
	}
	return p, nil
}
