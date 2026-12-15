//go:build windows

package main

import (
	"context"
	"log"

	"golang.org/x/sys/windows/svc"
)

type karonWindowsService struct {
	run func(ctx context.Context)
}

func (s *karonWindowsService) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.run(ctx)
	}()

	status <- svc.Status{State: svc.Running, Accepts: accepted}

	for {
		select {
		case <-done:
			status <- svc.Status{State: svc.StopPending}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}

// maybeRunAsWindowsService detects if karon-agent.exe was launched by the Windows Service Control Manager (SCM).
// If so, runs the daemon loop natively as Windows Service "KaronAgent" and returns true.
func maybeRunAsWindowsService(run func(ctx context.Context)) bool {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false
	}
	if err := svc.Run("KaronAgent", &karonWindowsService{run: run}); err != nil {
		log.Printf("[karon-agent] windows service error: %v", err)
	}
	return true
}
