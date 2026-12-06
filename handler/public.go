package handler

import "strings"

func (g *Gateway) isPublic(path string) bool {
	if g.Public[path] {
		return true
	}
	for _, prefix := range g.PublicPrefixes {
		if prefix != "" && strings.HasPrefix(path, prefix) {
			return true
		}
	}
	return false
}
