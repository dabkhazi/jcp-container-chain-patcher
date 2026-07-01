@echo off
if "%~1"=="" (
    echo Использование: patch.bat ^<alias^> ^<password^> ^<user_cert^> ^<ca_cert1^> [ca_cert2...]
    exit /b 1
)
java -cp "lib/*" io.github.dabkhazi.jcp.ContainerChainPatcher %*