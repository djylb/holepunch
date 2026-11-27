package mod

import . "net" // want "nodirectnet"

// Keep each dot import in its own file so their types do not collide.
func dialAndClose(addr string) error {
	c, err := Dial("udp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}
