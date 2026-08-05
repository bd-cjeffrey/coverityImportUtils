 **These scripts can be used to convert output from tools like Black Duck Signal, and GitHub Application Security (GHAS) to JSON that can be imported into Coverity Connect**
 
 ----------------------------------------------------------------------
 #ghas_to_coverity.py Usage:
 
    python ghas_to_coverity.py <ghas json file> -o coverity_import.json
    --source-root /path/to/source

 where /path/to/source is the file path to the local OpenSSL codebase
  
 Use --states open,fixed,dismissed to include non-open alerts (default is open only)

  #import to an idir (will be created if it doesn't exist already):
  
    cov-import-results --dir idir  coverity_import.json

  #commit results to a Connect stream:
  
    cov-commit-defects --dir idir --url HOST_URL --user USER --port 8080 --stream STREAM
  
-----------------------------------------------------------------------------------------
#signal_to_coverity.py Usage:

    python signal_to_coverity.py <sarif file> -o coverity_import.json 
    --source-root /path/to/source

where /path/to/source is the file path to the localcodebase

#import to an idir (will be created if it doesn't exist already):
  
    cov-import-results --dir idir  coverity_import.json

#commit results to a Connect stream:
  
    cov-commit-defects --dir idir --url HOST_URL --user USER --port 8080 --stream STREAM

-----------------------------------------------------------------------------------------
  #claude_to_coverity.py Usage:

     python claude_to_coverity.py <sarif file>  -o claude_coverity.json \
      --source-root /path/to/source

  #import to an idir (will be created if it doesn't exist already)

      cov-import-results --dir idir --cpp claude_coverity.json

  #commit results to Connect stream:

      cov-commit-defects --dir idir --url HOST_URL --user USER --port 8080 --stream STREAM

  -----------------------------------------------------------------------------------------------
