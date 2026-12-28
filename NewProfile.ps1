# Stored regex matches

	$manager = @{label='Manager';expression={$_.manager -replace '^CN=|,.*$'}}
    $memberOf = @{n='MemberOf';e={ ($_.MemberOf -replace '^CN=([^,]+).+$','$1') -join ';' }}

#################################################
##          Creating Shared Functions          ##
#################################################

# Function to do some data coloring based on data matching
# To use a simple wildcard match instead of a regular expression, pass the -SimpleMatch switch
# Usage:  Format-Color @{'Text to match' = 'Color'}
# Usage:  Format-Color @{'Text1' = 'Color1'; 'Text2' = 'Color2'}
# Example:  Get-QADComputer -sizelimit 100 | select name,OSName | Format-color @{'XP' = 'Red'; 'Windows 2000' = 'Magenta'; '2003' = 'DarkRed'; 'Windows 7 Enterprise' = "Green"}
# Source:  http://www.bgreco.net/powershell/format-color/


function Format-Color([hashtable] $Colors = @{}, [switch] $SimpleMatch) {
	$lines = ($input | Out-String) -replace "`r", "" -split "`n"
	foreach($line in $lines) {
		$color = ''
		foreach($pattern in $Colors.Keys){
			if(!$SimpleMatch -and $line -match $pattern) { $color = $Colors[$pattern] }
			elseif ($SimpleMatch -and $line -like $pattern) { $color = $Colors[$pattern] }
		}
		if($color) {
			Write-Host -ForegroundColor $color $line
		} else {
			Write-Host $line
		}
	}
}

# Function to run a garbage collection to free up memory
# Usage: 	run-gc

	Function run-gc() 
		{
		   [void]([System.GC]::Collect())
		}

# Creates a new function to get a devicename by IP Address.

function global:Get-IPAddress {
	[CmdletBinding()]            
	 Param             
	   (                       
	    [Parameter(Position=1,
	               ValueFromPipeline=$true,
	               ValueFromPipelineByPropertyName=$true)]
	    [String[]]$ComputerName = $env:COMPUTERNAME,
	    [Switch]$IPV6only,
	    [Switch]$IPV4only
	   )#End Param

	Begin            
	{            
	 Write-Verbose "`n Checking IP Address . . .`n"
	 $i = 0            
	}#Begin          
	Process            
	{
	    $ComputerName | ForEach-Object {
	        $HostName = $_

	        Try {
	            $AddressList = @(([net.dns]::GetHostEntry($HostName)).AddressList)
	        }
	        Catch {
	            "Cannot determine the IP Address on $HostName"
	        }

	        If ($AddressList.Count -ne 0)
	        {
	            $AddressList | ForEach-Object {
	            if ($IPV6only)
	                {
	                    if ($_.AddressFamily -eq "InterNetworkV6")
	                        {
	                            New-Object psobject -Property @{
	                                IPAddress    = $_.IPAddressToString
	                                ComputerName = $HostName
	                                } | Select ComputerName,IPAddress   
	                        }
	                }
	            if ($IPV4only)
	                {
	                    if ($_.AddressFamily -eq "InterNetwork")
	                        {
	                              New-Object psobject -Property @{
	                                IPAddress    = $_.IPAddressToString
	                                ComputerName = $HostName
	                               } | Select ComputerName,IPAddress   
	                        }
	                }
	            if (!($IPV6only -or $IPV4only))
	                {
	                      New-Object psobject -Property @{
	                        IPAddress    = $_.IPAddressToString
	                        ComputerName = $HostName
	                       } | Select ComputerName,IPAddress
	                }
	        }#IF
	        }#Foreach-Object(IPAddress)
	    }#Foreach-Object(ComputerName)

	}#Process

	}#Get-IPAddress

#New Function to get Hostname from IP. similar to nslookup.

function global:Get-DNSName {
	[CmdletBinding()]            
	 Param             
	   (                       
	    [Parameter(Position=1,
	               ValueFromPipeline=$true,
	               ValueFromPipelineByPropertyName=$true)]
	    [String[]]$IP
	   )#End Param

	Begin            
	{            
	 Write-Verbose "`n Checking IP Address . . .`n"
	 $i = 0            
	}#Begin          
	Process            
	{
	    Try {
	            $HostName = @(([net.dns]::GetHostEntry($IP)).HostName)
	    }
	    Catch {
	            "Cannot determine the DNSName on $IP"
	    }
	    
		$output = New-Object psobject
		$output | Add-Member -MemberType NoteProperty -Name IP -Value $($IP)
		$output | Add-Member -MemberType NoteProperty -Name HostName -Value $($HostName)
		$Output
	    }
	}

# function to ping host using .net rather than test-connection. Considerably faster, returning a true/false response.
#   sourced: https://gist.github.com/mbrownnycnyc/9913361
#   with reference to http://theadminguy.com/2009/04/30/portscan-with-powershell/

    function fastping {
      [CmdletBinding()]
          param(
          [String]$computername = "127.0.0.1",
          [int]$delay = 100
          )

      $ping = new-object System.Net.NetworkInformation.Ping
      # see http://msdn.microsoft.com/en-us/library/system.net.networkinformation.ipstatus%28v=vs.110%29.aspx
          try {
            if ($ping.send($computername,$delay).status -ne "Success") {
              return $false;
            }
            else {
              return $true;
            }
          } catch {
            return $false;
          }
    }
	

Function Get-UnixDate ($UnixDate) {
	If ($unixDate.tostring().length -eq 13){
   		[timezone]::CurrentTimeZone.ToLocalTime(([datetime]'1/1/1970').AddMilliSeconds($UnixDate))
	} else {
   [timezone]::CurrentTimeZone.ToLocalTime(([datetime]'1/1/1970').AddSeconds($UnixDate))
	}

}

# Reformats the pwsh prompt to do the following:
#   1. Adds a datetimestamp in dark grey
#   2. Checks the current working directory and
#      a. If shorter than 30 characters, adds it to the prompt, in green.
#      b. If longer than 30 characters, replaces everything up to the current folder with ...
#  Examples
#    02-12.09:12|C:\users> cd C:\windows\system32\WindowsPowerShell\
#    02-12.09:12|...\WindowsPowerShell> $path

Function Prompt {
    $dt = (get-date -format MM-dd.HH:mm)
    write-host "$dt|" -ForegroundColor DarkGray -NoNewline
    $([console]::ForegroundColor = 'Green')
    If ("$($executionContext.SessionState.Path.CurrentLocation.providerPath)>".Length -le 30) {
        "$($executionContext.SessionState.Path.CurrentLocation.providerPath)$('>' * ($nestedPromptLevel + 1)) ";
    } Else {
        "...\$(Split-Path -Path $executionContext.SessionState.Path.CurrentLocation.providerPath -Leaf)$('>' * ($nestedPromptLevel + 1)) ";
    } # End If.
}

 # Stolen from the fortune command in unix
    function fortune
       {
           [System.IO.File]::ReadAllText('c:\utils\scripts\fortunes\fortune.txt') -replace "`r`n", "`n" -split "`n%`n" | Get-Random
       }
# Remove the line below if you do not want fortune to run when PowerShell starts

    fortune; echo ''
