first start docker

to start:- npm run dev

to stop:- Get-NetTCPConnection -LocalPort 3000 | Select-Object OwningProcess
          and
          Stop-Process -Id <PID>